use resource_repository::{FileObjectRepository, SqliteRepository};
use std::path::PathBuf;
use std::process::Command;

use super::*;
use support::durable::{ExitRepository, Scratch, assert_no_secrets};

#[test]
fn sqlite_pending_and_terminal_wishes_reopen_without_restoring_body_availability_or_leases() {
    let fixtures = Fixtures::new();
    let scratch = Scratch::new("fetch-intent");
    let database = scratch.0.join("session.sqlite");
    let object_path = scratch.0.join("objects");
    let mut session =
        super::super::durable::seed(SqliteRepository::create(&database).unwrap(), &fixtures);
    let mut objects = FileObjectRepository::create(&object_path, STORE).unwrap();
    let handle = local(&session, &fixtures.actors[1]);
    let wish = intent(&fixtures, 0, ReplicaBodySelection::Full);
    session
        .request_file_fetch(&handle, FETCH, wish.clone(), &mut Entropy(0xc0))
        .unwrap();
    let later = FileFetchId::from_bytes([0xa4; 32]);
    session
        .request_file_fetch(&handle, later, wish.clone(), &mut Entropy(0xc0))
        .unwrap();
    assert_eq!(session.next_file_fetch(&handle).unwrap().unwrap().id, FETCH);
    cache(
        &mut session,
        &mut objects,
        &fixtures.bodies[0],
        &mut Entropy(0xc0),
    );
    drop((session.into_repository(), objects));
    let mut session = ResourceSession::open(
        SqliteRepository::open(&database).unwrap(),
        STORE,
        store_key(),
        &mut Entropy(0xf4),
    )
    .unwrap();
    let objects = FileObjectRepository::open(&object_path).unwrap();
    let handle = local(&session, &fixtures.actors[1]);
    assert_eq!(
        session.file_fetch_status(&handle, FETCH).unwrap().intent,
        wish
    );
    assert_eq!(
        session.file_fetch_status(&handle, FETCH).unwrap().phase,
        FileFetchPhase::Pending
    );
    for expected in [FETCH, later] {
        assert_eq!(
            session.next_file_fetch(&handle).unwrap().unwrap().id,
            expected
        );
    }
    assert_eq!(
        session
            .plan_collection(&selected(&fixtures.bodies[0]))
            .unwrap()
            .objects()
            .len(),
        2
    );
    let status = session
        .cancel_file_fetch(&handle, FETCH, &mut Entropy(0xc0))
        .unwrap();
    assert_eq!(session.next_file_fetch(&handle).unwrap().unwrap().id, later);
    session
        .cancel_file_fetch(&handle, later, &mut Entropy(0xc0))
        .unwrap();
    drop(session.into_repository());
    let session = ResourceSession::open(
        SqliteRepository::open(&database).unwrap(),
        STORE,
        store_key(),
        &mut Entropy(0xf4),
    )
    .unwrap();
    let handle = local(&session, &fixtures.actors[1]);
    assert_eq!(session.file_fetch_status(&handle, FETCH), Ok(&status));
    assert_eq!(status.phase, FileFetchPhase::Cancelled);
    assert_eq!(session.pending_file_fetches(&handle).unwrap().count(), 0);
    assert_eq!(
        objects.read(fixtures.bodies[0].root.id()).unwrap(),
        Some(fixtures.bodies[0].root.clone())
    );
}

#[test]
fn abrupt_request_acquisition_and_cancellation_keep_only_the_committed_original_wish() {
    let fixtures = Fixtures::new();
    let body = &fixtures.bodies[0];
    for stage in 0..3 {
        for after in [false, true] {
            let scratch = Scratch::new("fetch-intent-exit");
            let database = scratch.0.join("session.sqlite");
            let object_path = scratch.0.join("objects");
            let mut session = super::super::durable::seed(
                SqliteRepository::create(&database).unwrap(),
                &fixtures,
            );
            let mut objects = FileObjectRepository::create(&object_path, STORE).unwrap();
            cache(&mut session, &mut objects, body, &mut Entropy(0xc0));
            let handle = local(&session, &fixtures.actors[1]);
            let wish = intent(&fixtures, 0, ReplicaBodySelection::Full);
            if stage != 0 {
                session
                    .request_file_fetch(&handle, FETCH, wish.clone(), &mut Entropy(0xc0))
                    .unwrap();
            }
            drop((session.into_repository(), objects));
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "fetch::intents::durable::file_fetch_crash_worker",
                    "--ignored",
                    "--nocapture",
                ])
                .env("NOOSALT_TEST_FILE_FETCH_ROOT", &scratch.0)
                .env("NOOSALT_TEST_FILE_FETCH_STAGE", stage.to_string())
                .env(
                    "NOOSALT_TEST_FILE_FETCH_AFTER",
                    if after { "1" } else { "0" },
                )
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "stage {stage}/{after}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                stdout.contains("running 1 test") && !stdout.contains("test result:"),
                "worker did not exit at the selected seam: {stdout}"
            );
            let mut session = ResourceSession::open(
                SqliteRepository::open(&database).unwrap(),
                STORE,
                store_key(),
                &mut Entropy(0xf4),
            )
            .unwrap();
            let mut objects = FileObjectRepository::open(&object_path).unwrap();
            let handle = local(&session, &fixtures.actors[1]);
            let expected = if after {
                Some(match stage {
                    0 => FileFetchPhase::Pending,
                    1 => FileFetchPhase::Acquired,
                    _ => FileFetchPhase::Cancelled,
                })
            } else if stage == 0 {
                None
            } else {
                Some(FileFetchPhase::Pending)
            };
            assert_eq!(
                session
                    .file_fetch_status(&handle, FETCH)
                    .ok()
                    .map(|status| {
                        assert_eq!(status.intent, wish);
                        status.phase
                    }),
                expected
            );
            assert_eq!(
                session.pending_file_fetches(&handle).unwrap().count(),
                usize::from(expected == Some(FileFetchPhase::Pending))
            );
            let plan = session.plan_collection(&selected(body)).unwrap();
            assert_eq!(
                plan.objects().len(),
                2,
                "no wish or result may restore a lease or pin remote cache"
            );
            let _ = session.begin_collection(plan, &mut Entropy(0xc0)).unwrap();
            while session
                .advance_collection(&mut objects, &mut Entropy(0xc0))
                .unwrap()
                .is_some()
            {}
            for object in std::iter::once(&body.root).chain(&body.chunks) {
                assert!(objects.read(object.id()).unwrap().is_none());
            }
            assert_eq!(
                session
                    .file_fetch_status(&handle, FETCH)
                    .ok()
                    .map(|status| status.phase),
                expected
            );
            assert_no_secrets(
                &scratch.0,
                &[
                    store_key().expose_secret(),
                    fixtures.key.expose_secret(),
                    body.content.root().key().expose_secret(),
                    b"private\0\xff",
                ],
            );
        }
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn file_fetch_crash_worker() {
    let root = PathBuf::from(std::env::var_os("NOOSALT_TEST_FILE_FETCH_ROOT").unwrap());
    let stage: usize = std::env::var("NOOSALT_TEST_FILE_FETCH_STAGE")
        .unwrap()
        .parse()
        .unwrap();
    let after = std::env::var("NOOSALT_TEST_FILE_FETCH_AFTER").unwrap() == "1";
    assert!(stage < 3);
    let fixtures = Fixtures::new();
    let mut session = ResourceSession::open(
        ExitRepository {
            inner: SqliteRepository::open(root.join("session.sqlite")).unwrap(),
            commits: 0,
            exit: Some((1, after)),
        },
        STORE,
        store_key(),
        &mut Entropy(0xf4),
    )
    .unwrap();
    let handle = local(&session, &fixtures.actors[1]);
    if stage == 0 {
        session
            .request_file_fetch(
                &handle,
                FETCH,
                intent(&fixtures, 0, ReplicaBodySelection::Full),
                &mut Entropy(0xc0),
            )
            .unwrap();
    } else if stage == 1 {
        let mut objects = FileObjectRepository::open(root.join("objects")).unwrap();
        let (_source, incoming) = connect(
            fixtures.sender.kernel().unwrap(),
            &fixtures.actors[0],
            session.kernel().unwrap(),
            &fixtures.actors[1],
        );
        let kernel = session.kernel().unwrap();
        let intake = kernel
            .open_replica_intake(&incoming.1, &incoming.0, target())
            .unwrap();
        let intake = kernel
            .open_replica_file_intake(intake, &incoming.0, fixtures.versions[0], &[])
            .unwrap();
        let mut round = session
            .begin_file_fetch(
                &mut objects,
                &handle,
                FETCH,
                intake,
                &incoming.0,
                &fixtures.key,
            )
            .unwrap();
        loop {
            match session
                .advance_replica_body(&mut objects, &incoming.0, round.round_mut(), &mut NoEntropy)
                .unwrap()
            {
                ReplicaBodyFetchStep::Retained(_) => {}
                ReplicaBodyFetchStep::Complete => break,
                ReplicaBodyFetchStep::Fetch(_) => panic!("crash fixture body was not cached"),
            }
        }
        session
            .finish_file_fetch(&objects, &handle, &incoming.0, round, &mut Entropy(0xc0))
            .unwrap();
    } else {
        session
            .cancel_file_fetch(&handle, FETCH, &mut Entropy(0xc0))
            .unwrap();
    }
    panic!("task worker did not reach its abrupt commit seam");
}
