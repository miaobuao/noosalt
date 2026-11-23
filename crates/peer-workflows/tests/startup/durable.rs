use std::path::{Path, PathBuf};
use std::process::Command;

use local_repository::{SqliteInstallationRepository, SqliteRepository};
use protocol_types::LocalRecordId;
use protocol_types::codec::{Decoder, SchemaVersion, WireValue};
use protocol_types::local::{EncryptedLocalRecordV1, LocalRecordPurpose};
use replica_kernel::repository::{
    BootstrapSnapshot, InstallationDatabaseState, InstallationRepository, Repository,
    RepositoryError, RepositoryTransaction, StoredRecord,
};

use super::*;
use support::durable::{Scratch, assert_no_secrets};

const SEAMS: [Seam; 4] = [Seam::Plan, Seam::Format, Seam::Commit, Seam::Completion];

struct ExitInstallation {
    inner: SqliteInstallationRepository,
    seam: Seam,
    after: bool,
}

impl ExitInstallation {
    fn boundary(&self, seam: Seam, after: bool) {
        if self.seam == seam && self.after == after {
            std::process::exit(0);
        }
    }
}
impl Repository for ExitInstallation {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }
    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.inner.read(key)
    }
    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        self.boundary(Seam::Commit, false);
        self.inner.commit(transaction)?;
        self.boundary(Seam::Commit, true);
        Ok(())
    }
}
impl InstallationRepository for ExitInstallation {
    fn database_state(&self) -> InstallationDatabaseState {
        self.inner.database_state()
    }
    fn installation_id(&mut self) -> Result<Option<LocalStoreId>, RepositoryError> {
        self.inner.installation_id()
    }
    fn bind_installation(&mut self, store: LocalStoreId) -> Result<(), RepositoryError> {
        self.inner.bind_installation(store)
    }
    fn bootstrap_snapshot(&mut self, length: usize) -> Result<BootstrapSnapshot, RepositoryError> {
        self.inner.bootstrap_snapshot(length)
    }
    fn begin_bootstrap(&mut self, store: LocalStoreId) -> Result<(), RepositoryError> {
        self.inner.begin_bootstrap(store)
    }
    fn save_bootstrap_plan(
        &mut self,
        store: LocalStoreId,
        plan: &[u8],
    ) -> Result<(), RepositoryError> {
        self.boundary(Seam::Plan, false);
        self.inner.save_bootstrap_plan(store, plan)?;
        self.boundary(Seam::Plan, true);
        Ok(())
    }
    fn complete_bootstrap(
        &mut self,
        store: LocalStoreId,
        plan: LocalBootstrapPlanId,
    ) -> Result<(), RepositoryError> {
        self.boundary(Seam::Completion, false);
        self.inner.complete_bootstrap(store, plan)?;
        self.boundary(Seam::Completion, true);
        Ok(())
    }
    fn prepare_database(&mut self) -> Result<(), RepositoryError> {
        self.boundary(Seam::Format, false);
        self.inner.prepare_database()?;
        self.boundary(Seam::Format, true);
        Ok(())
    }
}

fn assert_writer_owned(path: &Path) {
    assert!(matches!(
        SqliteRepository::discover(path),
        Err(RepositoryError::Busy)
    ));
    assert!(matches!(
        SqliteRepository::reserve_create(path),
        Err(RepositoryError::Busy)
    ));
}

fn plan_values(bytes: &[u8]) -> [EncryptedLocalRecordV1; 2] {
    let mut decoder = Decoder::new(bytes);
    decoder.array(5).unwrap();
    SchemaVersion::decode(&mut decoder).unwrap();
    assert_eq!(decoder.bytes().unwrap(), b"resource-session-creation-v1");
    assert_eq!(LocalStoreId::decode(&mut decoder).unwrap(), STORE);
    let values = [
        EncryptedLocalRecordV1::decode(&mut decoder).unwrap(),
        EncryptedLocalRecordV1::decode(&mut decoder).unwrap(),
    ];
    decoder.finish().unwrap();
    values
}

#[test]
fn startup_process_exits_at_each_plan_format_transaction_and_handoff_boundary_recover_original_work()
 {
    for (index, seam) in SEAMS.into_iter().enumerate() {
        for after in [false, true] {
            let scratch = Scratch::new("installation-startup");
            let database = scratch.0.join("repository.sqlite");
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "durable::startup_exit_worker",
                    "--ignored",
                    "--nocapture",
                ])
                .env("NOOSALT_TEST_STARTUP_DATABASE", &database)
                .env("NOOSALT_TEST_STARTUP_SEAM", index.to_string())
                .env("NOOSALT_TEST_STARTUP_AFTER", if after { "1" } else { "0" })
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{seam:?}/{after}: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let plan_path = scratch.0.join("repository.sqlite.bootstrap.plan");
            let prior = plan_path
                .try_exists()
                .unwrap()
                .then(|| std::fs::read(&plan_path).unwrap());
            let mut startup = InstallationStartup::new(
                SqliteRepository::discover(&database)
                    .unwrap()
                    .into_repository(),
            );
            assert_writer_owned(&database);
            let completed = seam == Seam::Completion && after;
            if !completed {
                let request = startup.begin_key_request().unwrap();
                assert_eq!(
                    request.action(),
                    if prior.is_some() {
                        InstallationKeyAction::Unseal
                    } else {
                        InstallationKeyAction::Provision
                    }
                );
                startup
                    .complete_key_request(
                        request,
                        Ok(ProtectedStoreKey::system_software(STORE, store_key())),
                    )
                    .unwrap();
            }
            let host = startup.finish(&mut Entropy(0x90)).unwrap();
            assert_writer_owned(&database);
            assert_eq!(host.store_id(), STORE);
            assert_eq!(
                host.lock_state(),
                if completed {
                    HostLockState::Locked
                } else {
                    HostLockState::Unlocked
                }
            );
            let saved = std::fs::read(&plan_path).unwrap();
            if let Some(prior) = prior {
                assert_eq!(saved, prior);
            }
            assert_no_secrets(&scratch.0, &[store_key().expose_secret()]);
            drop(host);
            let repository = SqliteRepository::open(&database).unwrap();
            let keys = [
                LocalRecordId::from_bytes([0; 32]),
                store_key().record_id(
                    STORE,
                    LocalRecordPurpose::SessionFrontier,
                    b"session-frontier-v1",
                ),
            ];
            for (key, value) in keys.into_iter().zip(plan_values(&saved)) {
                assert_eq!(
                    repository.read(key).unwrap(),
                    Some(StoredRecord {
                        revision: RecordRevision::FIRST,
                        value
                    })
                );
            }
            drop(repository);
            let cold = InstallationStartup::new(
                SqliteRepository::discover(&database)
                    .unwrap()
                    .into_repository(),
            )
            .finish(&mut NeverEntropy)
            .unwrap();
            assert_eq!(cold.lock_state(), HostLockState::Locked);
            assert!(cold.session().is_err());
        }
    }
}

#[test]
fn a_completed_installation_with_a_missing_database_remains_rejected_after_the_original_file_returns()
 {
    let scratch = Scratch::new("installation-missing-database");
    let database = scratch.0.join("repository.sqlite");
    let mut startup = InstallationStartup::new(
        SqliteRepository::discover(&database)
            .unwrap()
            .into_repository(),
    );
    startup.begin_creation(&mut Entropy(0x41)).unwrap();
    let request = startup.begin_key_request().unwrap();
    startup
        .complete_key_request(
            request,
            Ok(ProtectedStoreKey::system_software(STORE, store_key())),
        )
        .unwrap();
    drop(startup.finish(&mut Entropy(0x60)).unwrap());
    let moved = scratch.0.join("original.sqlite");
    std::fs::rename(&database, &moved).unwrap();
    let mut startup = InstallationStartup::new(
        SqliteRepository::discover(&database)
            .unwrap()
            .into_repository(),
    );
    assert_eq!(startup.inspect(), Err(StartupError::InvalidState));
    assert!(!database.try_exists().unwrap());
    assert_writer_owned(&database);
    std::fs::rename(moved, &database).unwrap();
    let failure = startup.finish(&mut NeverEntropy).err().unwrap();
    assert_eq!(failure.error(), &StartupError::InvalidState);
    assert_writer_owned(&database);
    drop(failure);
    let host = InstallationStartup::new(
        SqliteRepository::discover(&database)
            .unwrap()
            .into_repository(),
    )
    .finish(&mut NeverEntropy)
    .unwrap();
    assert_eq!(host.lock_state(), HostLockState::Locked);
}

#[test]
#[ignore = "subprocess helper exits without startup, session or SQLite destructors"]
fn startup_exit_worker() {
    let database = PathBuf::from(std::env::var_os("NOOSALT_TEST_STARTUP_DATABASE").unwrap());
    let index: usize = std::env::var("NOOSALT_TEST_STARTUP_SEAM")
        .unwrap()
        .parse()
        .unwrap();
    let after = std::env::var("NOOSALT_TEST_STARTUP_AFTER").unwrap() == "1";
    let repository = ExitInstallation {
        inner: SqliteRepository::discover(&database)
            .unwrap()
            .into_repository(),
        seam: SEAMS[index],
        after,
    };
    let mut startup = InstallationStartup::new(repository);
    startup.begin_creation(&mut Entropy(0x41)).unwrap();
    let request = startup.begin_key_request().unwrap();
    startup
        .complete_key_request(
            request,
            Ok(ProtectedStoreKey::system_software(STORE, store_key())),
        )
        .unwrap();
    if let Err(_err) = startup.finish(&mut Entropy(0x60)) {}
    panic!("expected abrupt startup exit")
}
