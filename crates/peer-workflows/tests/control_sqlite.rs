#![cfg(unix)]

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use local_repository::SqliteRepository;
use peer_workflows::FileWriteIntent;
use peer_workflows::{FileOperationStage, ResourceSession};
use protocol_types::codec::WireValue;
use protocol_types::{LocalRecordId, ObjectId, OperationId};
use replica_kernel::authority::{DomainChange, Role};
use replica_kernel::repository::{
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use replica_kernel::{ControlStatus, ControlTransition, RuleError};

use crate::support;
use support::*;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let directory = std::env::temp_dir().join(format!(
                "noosalt-control-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&directory) {
                Ok(()) => return Self(directory.join("repository.sqlite")),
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

// Exit at the repository boundary, without destructors or an acknowledgement.
struct ExitRepository {
    inner: SqliteRepository,
    exit: Option<bool>,
    expected_writes: usize,
}

impl Repository for ExitRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.inner.read(key)
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        if let Some(after_commit) = self.exit {
            assert_eq!(transaction.writes.len(), self.expected_writes);
            if after_commit {
                self.inner.commit(transaction).unwrap();
            }
            std::process::exit(0);
        }
        self.inner.commit(transaction)
    }
}

#[test]
fn sqlite_control_crashes_recover_exactly_the_committed_deny_barrier_and_keep_wal_private() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let scratch = Scratch::new();
    let (mut session, manager) = setup_repository_ready(
        SqliteRepository::create(&scratch.0).unwrap(),
        &[&alice, &bob],
        0xf0,
    );
    set_member_ready(
        &mut session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Editor),
        vec![],
        1,
    );
    let first = file(session.kernel().unwrap(), &bob, vec![], 0x61);
    session
        .retain_history_candidate(first.original(), &mut Entropy(0x50))
        .unwrap();
    // Persist a real seal closure before the crash, not just empty memberships.
    let seal = domain_record(
        session.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::Seal,
        vec![first.id()],
        2,
    );
    let id = protocol_types::DomainControlId::from_object_id(seal.object_id());
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(seal)),
            &mut Entropy(0x70),
        )
        .unwrap();
    session
        .finish_domain(
            DOMAIN,
            id,
            &seal_index(session.kernel().unwrap(), vec![first.id()]),
            &mut Entropy(0x71),
        )
        .unwrap();
    let baseline = session.kernel().unwrap().control_checkpoint();
    let removal = domain_record(
        session.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: None,
        },
        vec![],
        3,
    );
    drop(session.into_repository());
    for committed in [false, true] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "control_sqlite::control_crash_worker",
                "--ignored",
                "--nocapture",
            ])
            .env("NOOSALT_TEST_CONTROL_DATABASE", &scratch.0)
            .env(
                "NOOSALT_TEST_CONTROL_COMMITTED",
                if committed { "1" } else { "0" },
            )
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        for entry in std::fs::read_dir(scratch.0.parent().unwrap()).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            for private in [
                alice.genesis.to_canonical_bytes(),
                bob.genesis.to_canonical_bytes(),
                first.original().to_canonical_bytes(),
                removal.to_canonical_bytes(),
                bob.subject.to_canonical_bytes(),
                first.id().object_id().as_bytes().to_vec(),
                vec![0x55; 32],
                store_key().expose_secret().to_vec(),
            ] {
                assert!(!bytes.windows(private.len()).any(|window| window == private));
            }
        }
        let session = ResourceSession::open(
            SqliteRepository::open(&scratch.0).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0x90),
        )
        .unwrap();
        let kernel = session.kernel().unwrap();
        let authority = kernel.authority(DOMAIN).unwrap();
        assert_eq!(
            authority.can_read(bob.subject.user),
            if committed {
                Err(RuleError::NotAuthorized)
            } else {
                Ok(())
            }
        );
        assert_eq!(
            authority.status(),
            if committed {
                ControlStatus::WaitingSeal
            } else {
                ControlStatus::Ready
            }
        );
        let caller = alice.caller(kernel);
        let proofs = if committed {
            vec![(
                protocol_types::DomainControlId::from_object_id(removal.object_id()),
                protocol_types::seal::HistorySealIndex::empty(DOMAIN).prove(RESOURCE),
            )]
        } else {
            Vec::new()
        };
        let reader = kernel
            .open_read(&caller, DOMAIN, RESOURCE, &proofs)
            .unwrap();
        assert_eq!(kernel.read_fact(&reader, first.id()).unwrap(), &first);
        if !committed {
            assert_eq!(kernel.control_checkpoint(), baseline);
        }
        drop(session.into_repository());
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn control_crash_worker() {
    let path = PathBuf::from(std::env::var_os("NOOSALT_TEST_CONTROL_DATABASE").unwrap());
    let committed = std::env::var("NOOSALT_TEST_CONTROL_COMMITTED").unwrap() == "1";
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let repository = ExitRepository {
        inner: SqliteRepository::open(&path).unwrap(),
        exit: Some(committed),
        expected_writes: 2,
    };
    let mut session =
        ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x80)).unwrap();
    let manager = protocol_crypto::ManagementSigningKey::generate(
        protocol_types::control::ControlScope::Domain(DOMAIN),
        &mut Entropy(0xe0),
    )
    .unwrap();
    let record = domain_record(
        session.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: None,
        },
        vec![],
        3,
    );
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut Entropy(0x81),
        )
        .unwrap();
    panic!("crash boundary was not reached");
}

const FILE_OPERATION: OperationId = OperationId::from_bytes([0x81; 32]);

fn file_intent() -> FileWriteIntent {
    FileWriteIntent::Create {
        target: target(),
        profile: PROFILE,
        write_policy: protocol_types::ResourceWritePolicy::DomainEditors,
        content: content(ObjectId::from_bytes([0x82; 32]), u64::MAX),
    }
}

#[test]
fn sqlite_file_commit_crashes_never_separate_metadata_from_the_operation_result() {
    let alice = Actor::new(10);
    let scratch = Scratch::new();
    let (mut session, _) = setup_repository_ready(
        SqliteRepository::create(&scratch.0).unwrap(),
        &[&alice],
        0xf0,
    );
    let caller = alice.caller(session.kernel().unwrap());
    let mut service = service();
    let mut entropy = Entropy(0x60);
    service
        .submit(
            &mut session,
            &caller,
            FILE_OPERATION,
            file_intent(),
            &mut entropy,
        )
        .unwrap();
    let fixed = service
        .prepare(&mut session, &caller, FILE_OPERATION, &mut entropy)
        .unwrap()
        .fact()
        .clone();
    let original = service
        .prepare_admission(
            &mut session,
            &caller,
            FILE_OPERATION,
            &alice.device,
            &mut entropy,
        )
        .unwrap()
        .fact()
        .clone();
    drop(session.into_repository());
    for committed in [false, true] {
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "control_sqlite::file_crash_worker",
                "--ignored",
                "--nocapture",
            ])
            .env("NOOSALT_TEST_FILE_DATABASE", &scratch.0)
            .env(
                "NOOSALT_TEST_FILE_COMMITTED",
                if committed { "1" } else { "0" },
            )
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        for entry in std::fs::read_dir(scratch.0.parent().unwrap()).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap();
            for private in [
                fixed.to_canonical_bytes(),
                original.original().to_canonical_bytes(),
                file_intent().to_canonical_bytes(),
                vec![0x55; 32],
                store_key().expose_secret().to_vec(),
            ] {
                assert!(!bytes.windows(private.len()).any(|window| window == private));
            }
        }
        let session = ResourceSession::open(
            SqliteRepository::open(&scratch.0).unwrap(),
            STORE,
            store_key(),
            &mut entropy,
        )
        .unwrap();
        let caller = alice.caller(session.kernel().unwrap());
        let status = service.observe(&session, &caller, FILE_OPERATION).unwrap();
        assert_eq!(
            service
                .reauthorize(&session, &caller, FILE_OPERATION)
                .unwrap()
                .fact(),
            &original
        );
        assert_eq!(
            status.stage,
            if committed {
                FileOperationStage::MetadataCommitted
            } else {
                FileOperationStage::Planned
            }
        );
        assert_eq!(
            session.kernel().unwrap().retained_fact_count(),
            u64::from(committed)
        );
        assert_eq!(
            service
                .fixed_fact(&session, &caller, FILE_OPERATION)
                .unwrap(),
            fixed
        );
        let reader = session
            .kernel()
            .unwrap()
            .open_read(&caller, DOMAIN, RESOURCE, &[])
            .unwrap();
        let history = session.kernel().unwrap().file_history(&reader).unwrap();
        assert_eq!(history.current(), status.metadata);
        assert_eq!(history.versions().len(), usize::from(committed));
        drop(session.into_repository());
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn file_crash_worker() {
    let path = PathBuf::from(std::env::var_os("NOOSALT_TEST_FILE_DATABASE").unwrap());
    let committed = std::env::var("NOOSALT_TEST_FILE_COMMITTED").unwrap() == "1";
    let alice = Actor::new(10);
    let mut session = ResourceSession::open(
        ExitRepository {
            inner: SqliteRepository::open(path).unwrap(),
            exit: Some(committed),
            expected_writes: 3,
        },
        STORE,
        store_key(),
        &mut Entropy(0x80),
    )
    .unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    let service = service();
    let prepared = service
        .reauthorize(&session, &caller, FILE_OPERATION)
        .unwrap();
    service
        .commit(
            &mut session,
            &caller,
            FILE_OPERATION,
            prepared,
            &mut Entropy(0x81),
        )
        .unwrap();
    panic!("crash boundary was not reached");
}
