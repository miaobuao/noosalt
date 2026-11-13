#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use resource_core::repository::{
    ObjectRepository, Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use resource_core::retention::{ObjectState, ProtectionReason, ProtectionRoot};
use resource_crypto::{SealedObject, seal_object};
use resource_repository::{FileObjectRepository, SqliteRepository};
use resource_service::ResourceSession;
use resource_types::cipher::{CipherKind, CipherObjectV1};
use resource_types::*;

mod support;
use support::*;

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "noosalt-collection-{}-{}",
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
}
impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

fn sample(seed: u8) -> SealedObject {
    seal_object(
        DOMAIN,
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        b"private eviction fixture\0\xff",
        &mut Entropy(seed),
    )
    .unwrap()
}

struct ExitRepository {
    inner: SqliteRepository,
    commits: usize,
    exit: Option<(usize, bool)>,
}
impl Repository for ExitRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }
    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.inner.read(key)
    }
    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        self.commits += 1;
        if let Some((sequence, after)) = self.exit
            && self.commits == sequence
        {
            assert_eq!(transaction.writes.len(), 2);
            if after {
                self.inner.commit(transaction).unwrap();
            }
            std::process::exit(0);
        }
        self.inner.commit(transaction)
    }
}

struct ExitObjects {
    inner: FileObjectRepository,
    exit: Option<bool>,
}
impl ObjectRepository for ExitObjects {
    fn store_id(&self) -> LocalStoreId {
        self.inner.store_id()
    }

    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }
    fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
        self.inner.read(id)
    }
    fn publish(&mut self, object: &CipherObjectV1) -> Result<ObjectId, RepositoryError> {
        self.inner.publish(object)
    }
    fn remove(&mut self, id: ObjectId) -> Result<(), RepositoryError> {
        if let Some(after) = self.exit {
            if after {
                self.inner.remove(id).unwrap();
            }
            std::process::exit(0);
        }
        self.inner.remove(id)
    }
}

#[test]
fn sqlite_and_object_crash_boundaries_never_remove_before_mark_or_lose_protected_work() {
    let cache = sample(1);
    let original = sample(3);
    let id = cache.object.id();
    // Before/after mark commit, unlink, and completion commit. No sleeps or
    // graceful drops stand in for abrupt process-exit recovery at the seam.
    for boundary in 0..6 {
        let scratch = Scratch::new();
        let mut entropy = Entropy(0x60);
        let database = scratch.0.join("repository.sqlite");
        let object_root = scratch.0.join("objects");
        let mut session = ResourceSession::create(
            SqliteRepository::create(&database).unwrap(),
            STORE,
            store_key(),
            &mut entropy,
        )
        .unwrap();
        let mut objects = FileObjectRepository::create(&object_root, STORE).unwrap();
        session
            .cache_object(&mut objects, &cache.object, &mut entropy)
            .unwrap();
        session
            .protect_objects(
                ProtectionRoot {
                    id: RetentionRootId::from_bytes([0x90; 32]),
                    reason: ProtectionReason::LocalOriginal,
                    objects: CanonicalSet::new(vec![original.object.id()]),
                },
                &mut entropy,
            )
            .unwrap();
        session
            .publish_object(&mut objects, &original.object, &mut entropy)
            .unwrap();
        drop(session.into_repository());
        drop(objects);
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "collection_crash_worker",
                "--ignored",
                "--nocapture",
            ])
            .env("NOOSALT_TEST_COLLECTION_ROOT", &scratch.0)
            .env("NOOSALT_TEST_COLLECTION_BOUNDARY", boundary.to_string())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "boundary {boundary}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut session = ResourceSession::open(
            SqliteRepository::open(database).unwrap(),
            STORE,
            store_key(),
            &mut entropy,
        )
        .unwrap();
        let mut objects = FileObjectRepository::open(object_root).unwrap();
        let expected = match boundary {
            0 => ObjectState::Present,
            5 => ObjectState::Missing,
            _ => ObjectState::Deleting,
        };
        assert_eq!(session.retention().unwrap().object_state(id), expected);
        assert_eq!(objects.read(id).unwrap().is_some(), boundary < 3);
        assert_eq!(
            objects.read(original.object.id()),
            Ok(Some(original.object.clone()))
        );
        assert!(
            session
                .retention()
                .unwrap()
                .is_protected(original.object.id())
        );
        assert_eq!(
            session
                .advance_collection(&mut objects, &mut entropy)
                .unwrap(),
            (expected == ObjectState::Deleting).then_some(id)
        );
        assert_eq!(
            session
                .advance_collection(&mut objects, &mut entropy)
                .unwrap(),
            None
        );
        assert_eq!(objects.read(id).unwrap().is_some(), boundary == 0);
        assert_eq!(
            session.retention().unwrap().object_state(id),
            if boundary == 0 {
                ObjectState::Present
            } else {
                ObjectState::Missing
            }
        );
        let mut pending = vec![scratch.0.clone()];
        while let Some(path) = pending.pop() {
            for entry in std::fs::read_dir(path).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                    continue;
                }
                let bytes = std::fs::read(path).unwrap();
                for private in [
                    b"private eviction fixture\0\xff".as_slice(),
                    cache.key.expose_secret().as_slice(),
                    original.key.expose_secret().as_slice(),
                    store_key().expose_secret().as_slice(),
                ] {
                    assert!(!bytes.windows(private.len()).any(|window| window == private));
                }
            }
        }
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn collection_crash_worker() {
    let root = PathBuf::from(std::env::var_os("NOOSALT_TEST_COLLECTION_ROOT").unwrap());
    let boundary: usize = std::env::var("NOOSALT_TEST_COLLECTION_BOUNDARY")
        .unwrap()
        .parse()
        .unwrap();
    let exit = match boundary {
        0..=1 => Some((1, boundary == 1)),
        4..=5 => Some((2, boundary == 5)),
        _ => None,
    };
    let repository = ExitRepository {
        inner: SqliteRepository::open(root.join("repository.sqlite")).unwrap(),
        commits: 0,
        exit,
    };
    let mut objects = ExitObjects {
        inner: FileObjectRepository::open(root.join("objects")).unwrap(),
        exit: match boundary {
            2 => Some(false),
            3 => Some(true),
            _ => None,
        },
    };
    let mut entropy = Entropy(0x80);
    let mut session = ResourceSession::open(repository, STORE, store_key(), &mut entropy).unwrap();
    let id = sample(1).object.id();
    let plan = session
        .retention()
        .unwrap()
        .evaluate(&CanonicalSet::new(vec![id]))
        .unwrap();
    let ticket = session
        .begin_collection(plan, &mut entropy)
        .unwrap()
        .pop()
        .unwrap();
    session
        .evict_object(&mut objects, ticket, &mut entropy)
        .unwrap();
    panic!("crash boundary was not reached");
}
