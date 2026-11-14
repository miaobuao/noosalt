use std::path::PathBuf;
use std::process::Command;

use resource_repository::{FileObjectRepository, SqliteRepository};
use resource_types::codec::WireValue;

use super::*;
use support::durable::{ExitRepository, Scratch, assert_no_secrets};

const ORIGINAL: &[u8] = b"private baseline body\0\xff, old source must remain recoverable";
const REPLACEMENT: &[u8] = b"private replacement\0\xff, retained independently of its baseline";

#[test]
fn abrupt_exit_keeps_initial_dependencies_and_post_publication_progress_encrypted_and_recoverable()
{
    let alice = Actor::new(10);
    // Four actual process exits: before/after initial atomic protection, and
    // before/after advancing over an already published/compacted chunk work.
    for seam in [1, 13] {
        for committed in [false, true] {
            let scratch = Scratch::new("file-edit");
            let database = scratch.0.join("repository.sqlite");
            let object_root = scratch.0.join("objects");
            let (mut session, _) = setup_repository_ready(
                SqliteRepository::create(&database).unwrap(),
                &[&alice],
                0xf0,
            );
            let mut objects = FileObjectRepository::create(&object_root, STORE).unwrap();
            let fact = baseline(&mut session, &mut objects, &alice, ORIGINAL);
            let owner = handle(&session, &alice);
            preserve(
                &mut session,
                &mut objects,
                &owner,
                fact.id(),
                2..4,
                REPLACEMENT,
            );
            let ResourceMetadata::File(version) = &fact.body().metadata else {
                unreachable!()
            };
            let source = version.content.root_id();
            let origin = session.file_import_status(&owner, IMPORT).unwrap().origin;
            drop(session.into_repository());
            drop(objects);
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "crashes::file_edit_crash_worker",
                    "--ignored",
                    "--nocapture",
                ])
                .env("NOOSALT_TEST_EDIT_ROOT", &scratch.0)
                .env("NOOSALT_TEST_EDIT_SEAM", seam.to_string())
                .env(
                    "NOOSALT_TEST_EDIT_COMMITTED",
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
            let import = session.file_import_status(&owner, IMPORT).unwrap();
            assert_eq!(import.origin, origin);
            assert_eq!(import.received, REPLACEMENT.len() as u64);
            let initialized = seam > 1 || committed;
            assert_eq!(
                session.file_edit_ids(&owner).unwrap().count(),
                usize::from(initialized)
            );
            assert_eq!(
                session.retention().unwrap().is_protected(source),
                initialized
            );
            if initialized {
                assert_eq!(
                    session.file_edit_status(&owner, IMPORT).unwrap().pieces,
                    u64::from(seam == 13 && committed)
                );
            }
            let work = ObjectWorkId::for_file_edit(IMPORT, 0);
            let original = if seam == 13 {
                let chunk = session
                    .read_chunk_work(&mut objects, &owner, work, &index())
                    .unwrap();
                Some((
                    objects.read(chunk.status.object).unwrap().unwrap(),
                    chunk.descriptor.to_canonical_bytes(),
                ))
            } else {
                None
            };
            let caller = alice.caller(session.kernel().unwrap());
            let assembly = session
                .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut Entropy(0xa0))
                .unwrap();
            drain(&mut session, &mut objects, &caller, &owner, &assembly);
            let result = session
                .finish_file_edit(&objects, &caller, &owner, assembly)
                .unwrap();
            let mut expected = ORIGINAL.to_vec();
            expected.splice(2..4, REPLACEMENT.iter().copied());
            assert_eq!(bytes(&objects, &result), expected);
            let chunk = session
                .read_chunk_work(&mut objects, &owner, work, &index())
                .unwrap();
            if let Some((original, descriptor)) = original {
                assert_eq!(objects.read(original.id()), Ok(Some(original)));
                assert_eq!(chunk.descriptor.to_canonical_bytes(), descriptor);
            }
            assert_no_secrets(
                &scratch.0,
                &[
                    ORIGINAL,
                    REPLACEMENT,
                    &expected,
                    result.index.expose_secret(),
                    result.root.key().expose_secret(),
                    version.content.root().key().expose_secret(),
                    chunk.descriptor.key().expose_secret(),
                    store_key().expose_secret(),
                    &origin.to_canonical_bytes(),
                ],
            );
            assert_eq!(session.kernel().unwrap().retained_fact_count(), 1);
        }
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn file_edit_crash_worker() {
    let root = PathBuf::from(std::env::var_os("NOOSALT_TEST_EDIT_ROOT").unwrap());
    let seam: usize = std::env::var("NOOSALT_TEST_EDIT_SEAM")
        .unwrap()
        .parse()
        .unwrap();
    let committed = std::env::var("NOOSALT_TEST_EDIT_COMMITTED").unwrap() == "1";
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
    let caller = alice.caller(session.kernel().unwrap());
    let assembly = session
        .open_file_edit(&mut objects, &caller, &owner, IMPORT, &mut Entropy(0x60))
        .unwrap();
    drain(&mut session, &mut objects, &caller, &owner, &assembly);
    panic!("crash boundary was not reached");
}
