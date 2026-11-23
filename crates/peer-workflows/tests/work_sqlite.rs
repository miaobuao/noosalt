#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::Command;

use local_repository::{FileObjectRepository, SqliteRepository};
use peer_workflows::{ChunkWorkInput, ObjectWorkPhase, ResourceSession};
use protocol_crypto::DomainIndexKey;
use protocol_types::*;
use replica_kernel::objects::seal_chunk;
use replica_kernel::repository::ObjectRepository;
use replica_kernel::retention::ObjectState;

use crate::support;
use support::durable::{ExitObjects, ExitRepository, Scratch, assert_no_secrets};
use support::*;

const WORK: ObjectWorkId = ObjectWorkId::from_bytes([0x81; 32]);
const BYTES: &[u8] =
    b"private crash-preserved work\0\xff, the DEK must survive every acknowledged seam";

fn input(index: &DomainIndexKey) -> ChunkWorkInput<'_> {
    ChunkWorkInput {
        target: target(),
        base: None,
        index,
        plaintext: BYTES,
    }
}

#[test]
fn abrupt_exit_at_every_work_seam_preserves_acknowledged_bytes_and_keys_without_plaintext_on_disk()
{
    let alice = Actor::new(10);
    let key = DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]);
    let expected = seal_chunk(&key, BYTES, &mut Entropy(0x60)).unwrap();
    let id = expected.object.id();
    // Before/after work commit, object publication, index commit and key-only
    // compaction. Abrupt exits exercise the real SQLite/file adapter seam.
    for boundary in 0..8 {
        let scratch = Scratch::new("work");
        let database = scratch.0.join("repository.sqlite");
        let object_root = scratch.0.join("objects");
        let (session, _) = setup_repository(
            SqliteRepository::create(&database).unwrap(),
            &[&alice],
            0xf0,
        );
        drop(session.into_repository());
        drop(FileObjectRepository::create(&object_root, STORE).unwrap());
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "work_sqlite::work_crash_worker",
                "--ignored",
                "--nocapture",
            ])
            .env("NOOSALT_TEST_WORK_ROOT", &scratch.0)
            .env("NOOSALT_TEST_WORK_BOUNDARY", boundary.to_string())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "boundary {boundary}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut session = ResourceSession::open(
            SqliteRepository::open(&database).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0x90),
        )
        .unwrap();
        let mut objects = FileObjectRepository::open(&object_root).unwrap();
        let kernel = session.kernel().unwrap();
        let owner = kernel.open_local_work(&alice.caller(kernel)).unwrap();
        assert_eq!(
            session.object_work_ids(&owner).unwrap().count(),
            usize::from(boundary != 0)
        );
        assert_eq!(objects.read(id).unwrap().is_some(), boundary >= 3);
        assert_eq!(
            session.retention().unwrap().object_state(id),
            if boundary >= 5 {
                ObjectState::Present
            } else {
                ObjectState::Missing
            }
        );
        assert_eq!(session.retention().unwrap().is_protected(id), boundary != 0);
        if boundary != 0 {
            let recovered = session
                .read_chunk_work(&mut objects, &owner, WORK, &key)
                .unwrap();
            assert_eq!(
                recovered.descriptor.binding(),
                expected.descriptor.binding()
            );
            assert!(
                recovered.descriptor.key().expose_secret()
                    == expected.descriptor.key().expose_secret()
            );
            assert!(recovered.descriptor.fingerprint() == expected.descriptor.fingerprint());
            assert_eq!(
                session.object_work_status(&owner, WORK).unwrap().phase,
                if boundary == 7 {
                    ObjectWorkPhase::Published
                } else {
                    ObjectWorkPhase::Staged
                }
            );
            assert_eq!(
                session
                    .read_object_work(&mut objects, &owner, WORK)
                    .unwrap()
                    .as_bytes(),
                BYTES
            );
        }
        let resumed = session
            .advance_object_work(&mut objects, &owner, &mut Entropy(0xa0))
            .unwrap();
        assert_eq!(resumed.is_some(), (1..7).contains(&boundary));
        if boundary != 0 {
            let recovered = session
                .stage_chunk_work(&mut objects, &owner, WORK, &input(&key), &mut Entropy(0xa0))
                .unwrap();
            assert_eq!(
                recovered.descriptor.binding(),
                expected.descriptor.binding()
            );
            assert!(
                recovered.descriptor.key().expose_secret()
                    == expected.descriptor.key().expose_secret()
            );
            assert!(recovered.descriptor.fingerprint() == expected.descriptor.fingerprint());
            assert_eq!(
                session.object_work_status(&owner, WORK).unwrap().phase,
                ObjectWorkPhase::Published
            );
            assert_eq!(objects.read(id), Ok(Some(expected.object.clone())));
            assert_eq!(
                session
                    .read_object_work(&mut objects, &owner, WORK)
                    .unwrap()
                    .as_bytes(),
                BYTES
            );
        }
        assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
        assert_eq!(
            session.advance_object_work(&mut objects, &owner, &mut Entropy(0xb0)),
            Ok(None)
        );
        assert_no_secrets(
            &scratch.0,
            &[
                BYTES,
                expected.descriptor.key().expose_secret(),
                expected.descriptor.fingerprint().as_bytes(),
                key.expose_secret(),
                store_key().expose_secret(),
            ],
        );
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn work_crash_worker() {
    let root = PathBuf::from(std::env::var_os("NOOSALT_TEST_WORK_ROOT").unwrap());
    let boundary: usize = std::env::var("NOOSALT_TEST_WORK_BOUNDARY")
        .unwrap()
        .parse()
        .unwrap();
    let repository = ExitRepository {
        inner: SqliteRepository::open(root.join("repository.sqlite")).unwrap(),
        commits: 0,
        exit: match boundary {
            0..=1 => Some((1, boundary == 1)),
            4..=5 => Some((2, boundary == 5)),
            6..=7 => Some((3, boundary == 7)),
            _ => None,
        },
    };
    let mut objects = ExitObjects {
        inner: FileObjectRepository::open(root.join("objects")).unwrap(),
        publication_exit: match boundary {
            2 => Some(false),
            3 => Some(true),
            _ => None,
        },
        removal_exit: None,
    };
    let mut session =
        ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)).unwrap();
    let alice = Actor::new(10);
    let kernel = session.kernel().unwrap();
    let owner = kernel.open_local_work(&alice.caller(kernel)).unwrap();
    let key = DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]);
    session
        .stage_chunk_work(&mut objects, &owner, WORK, &input(&key), &mut Entropy(0x60))
        .unwrap();
    session
        .publish_object_work(&mut objects, &owner, WORK, &mut Entropy(0x70))
        .unwrap();
    panic!("crash boundary was not reached");
}
