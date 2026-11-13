#![cfg(target_os = "linux")]

use std::path::PathBuf;
use std::process::Command;

use resource_core::repository::ObjectRepository;
use resource_repository::{FileObjectRepository, SqliteRepository};
use resource_service::{FileImportPhase, ResourceSession};
use resource_types::ObjectWorkId;
use resource_types::codec::WireValue;

mod support;
use support::durable::{ExitRepository, Scratch, assert_no_secrets};
use support::imports::*;
use support::*;

#[test]
fn abrupt_exit_preserves_the_acknowledged_cursor_eof_and_both_piece_progress_barriers() {
    let alice = Actor::new(10);
    // Append and EOF, then chunk/root progress after the existing object work,
    // publication, index and key compaction barriers. Eight actual restarts.
    for seam in [2, 3, 7, 11] {
        for committed in [false, true] {
            let scratch = Scratch::new("file-import");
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
                    "file_import_crash_worker",
                    "--ignored",
                    "--nocapture",
                ])
                .env("NOOSALT_TEST_IMPORT_ROOT", &scratch.0)
                .env("NOOSALT_TEST_IMPORT_SEAM", seam.to_string())
                .env(
                    "NOOSALT_TEST_IMPORT_COMMITTED",
                    if committed { "1" } else { "0" },
                )
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "seam {seam}/{committed}: {}",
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
            let owner = handle(&session, &alice);
            let status = session.file_import_status(&owner, IMPORT).unwrap();
            assert_eq!(status.origin, range_origin());
            assert_eq!(
                status.received,
                if seam == 2 && !committed {
                    0
                } else {
                    BYTES.len() as u64
                }
            );
            assert_eq!(
                status.pieces,
                match seam {
                    7 => u64::from(committed),
                    11 => 1 + u64::from(committed),
                    _ => 0,
                }
            );
            assert_eq!(
                status.phase,
                if seam == 2 || (seam == 3 && !committed) {
                    FileImportPhase::Receiving
                } else if seam == 11 && committed {
                    FileImportPhase::Constructed
                } else {
                    FileImportPhase::Closing
                }
            );
            let work = ObjectWorkId::for_file_import(IMPORT, 0);
            let original = if seam >= 7 {
                let piece = session
                    .read_chunk_work(&mut objects, &owner, work, &index())
                    .unwrap();
                Some(objects.read(piece.status.object).unwrap().unwrap())
            } else {
                None
            };
            session
                .append_file_import(&owner, IMPORT, 0, BYTES, &mut Entropy(0xa0))
                .unwrap();
            session
                .finish_file_import(&owner, IMPORT, &mut Entropy(0xb0))
                .unwrap();
            drain(&mut session, &mut objects, &owner, &mut Entropy(0xc0));
            assert_body(&session, &mut objects, &owner, BYTES);
            if let Some(original) = original {
                assert_eq!(objects.read(original.id()), Ok(Some(original)));
            }
            assert_eq!(session.object_work_ids(&owner).unwrap().count(), 2);
            let chunk = session
                .read_chunk_work(&mut objects, &owner, work, &index())
                .unwrap();
            let root = session
                .read_file_import_result(&mut objects, &owner, IMPORT)
                .unwrap();
            assert_no_secrets(
                &scratch.0,
                &[
                    BYTES,
                    root.index.expose_secret(),
                    store_key().expose_secret(),
                    chunk.descriptor.key().expose_secret(),
                    root.root.key().expose_secret(),
                    chunk.descriptor.fingerprint().as_bytes(),
                    &range_origin().to_canonical_bytes(),
                ],
            );
            assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
        }
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn file_import_crash_worker() {
    let root = PathBuf::from(std::env::var_os("NOOSALT_TEST_IMPORT_ROOT").unwrap());
    let seam: usize = std::env::var("NOOSALT_TEST_IMPORT_SEAM")
        .unwrap()
        .parse()
        .unwrap();
    let committed = std::env::var("NOOSALT_TEST_IMPORT_COMMITTED").unwrap() == "1";
    let repository = ExitRepository {
        inner: SqliteRepository::open(root.join("repository.sqlite")).unwrap(),
        commits: 0,
        exit: Some((seam, committed)),
    };
    let mut session =
        ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)).unwrap();
    let mut objects = FileObjectRepository::open(root.join("objects")).unwrap();
    let alice = Actor::new(10);
    let owner = handle(&session, &alice);
    let mut entropy = Entropy(0x60);
    session
        .begin_file_import(&owner, IMPORT, &range_input(&index()), &mut entropy)
        .unwrap();
    session
        .append_file_import(&owner, IMPORT, 0, BYTES, &mut entropy)
        .unwrap();
    session
        .finish_file_import(&owner, IMPORT, &mut entropy)
        .unwrap();
    drain(&mut session, &mut objects, &owner, &mut entropy);
    panic!("crash boundary was not reached");
}
