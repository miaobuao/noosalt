#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::Command;

use local_repository::{FileObjectRepository, SqliteRepository};
use peer_workflows::ResourceSession;
use protocol_crypto::{SealedObject, seal_object};
use protocol_types::cipher::CipherKind;
use protocol_types::*;
use replica_kernel::repository::ObjectRepository;
use replica_kernel::retention::{ObjectState, ProtectionReason, ProtectionRoot};

use crate::support;
use support::durable::{ExitObjects, ExitRepository, Scratch, assert_no_secrets};
use support::*;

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

#[test]
fn sqlite_and_object_crash_boundaries_never_remove_before_mark_or_lose_protected_work() {
    let cache = sample(1);
    let original = sample(3);
    let id = cache.object.id();
    // Before/after mark commit, unlink, and completion commit. No sleeps or
    // graceful drops stand in for abrupt process-exit recovery at the seam.
    for boundary in 0..6 {
        let scratch = Scratch::new("collection");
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
                "collection_sqlite::collection_crash_worker",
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
        assert_no_secrets(
            &scratch.0,
            &[
                b"private eviction fixture\0\xff".as_slice(),
                cache.key.expose_secret().as_slice(),
                original.key.expose_secret().as_slice(),
                store_key().expose_secret().as_slice(),
            ],
        );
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
        publication_exit: None,
        removal_exit: match boundary {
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
