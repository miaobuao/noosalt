use std::path::PathBuf;
use std::process::Command;

use resource_core::objects::{ManifestNode, ManifestPosition, open_manifest};
use resource_repository::{FileObjectRepository, SqliteRepository};

use super::*;
use support::durable::{ExitObjects, ExitRepository, Scratch, assert_no_secrets};

pub(super) fn seed<R: Repository>(repository: R, fixtures: &Fixtures) -> ResourceSession<R> {
    let actors = &fixtures.actors;
    let (mut session, manager) =
        setup_repository_ready(repository, &[&actors[0], &actors[1]], 0xf0);
    set_member_ready(
        &mut session,
        &actors[0],
        &manager,
        actors[1].subject.user,
        Some(Role::Viewer),
        vec![],
        0x60,
    );
    let mut parents = Vec::new();
    let mut entropy = Entropy(0x71);
    for (body, expected) in fixtures.bodies.iter().zip(fixtures.versions) {
        let fact = retain(
            &mut session,
            &actors[0],
            parents,
            body.content.clone(),
            &mut entropy,
        );
        assert_eq!(fact.id(), expected);
        parents = vec![fact.id()];
    }
    session
}

fn open<'a>(
    session: &mut ResourceSession<impl Repository>,
    objects: &mut impl ObjectRepository,
    fixtures: &'a Fixtures,
    incoming: &Link,
) -> ReplicaBodyRound<'a> {
    let kernel = session.kernel().unwrap();
    let intake = kernel
        .open_replica_intake(&incoming.1, &incoming.0, target())
        .unwrap();
    let intake = kernel
        .open_replica_file_intake(intake, &incoming.0, fixtures.versions[0], &[])
        .unwrap();
    session
        .begin_replica_body(
            objects,
            intake,
            &incoming.0,
            &fixtures.key,
            ReplicaBodySelection::Full,
        )
        .unwrap()
}

#[test]
fn abrupt_body_publication_and_index_exits_keep_exact_ciphertext_without_saved_file_claims() {
    let fixtures = Fixtures::new();
    let body = &fixtures.bodies[0];
    let frames: Vec<_> = std::iter::once(&body.root).chain(&body.chunks).collect();
    assert_eq!(frames.len(), 2);
    for stage in 0..frames.len() {
        for seam in 0..2 {
            for after in [false, true] {
                let scratch = Scratch::new("replica-body");
                let database = scratch.0.join("repository.sqlite");
                let object_root = scratch.0.join("objects");
                drop(
                    seed(SqliteRepository::create(&database).unwrap(), &fixtures).into_repository(),
                );
                drop(FileObjectRepository::create(&object_root, STORE).unwrap());
                let output = Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "fetch::durable::replica_body_crash_worker",
                        "--ignored",
                        "--nocapture",
                    ])
                    .env("NOOSALT_TEST_REPLICA_BODY_ROOT", &scratch.0)
                    .env("NOOSALT_TEST_REPLICA_BODY_STAGE", stage.to_string())
                    .env("NOOSALT_TEST_REPLICA_BODY_SEAM", seam.to_string())
                    .env(
                        "NOOSALT_TEST_REPLICA_BODY_AFTER",
                        if after { "1" } else { "0" },
                    )
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "stage {stage}/{seam}/{after}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let stdout = String::from_utf8_lossy(&output.stdout);
                assert!(
                    stdout.contains("running 1 test"),
                    "worker was not selected: {stdout}"
                );
                assert!(
                    !stdout.contains("test result:"),
                    "worker returned without an abrupt exit: {stdout}"
                );

                let audit = Audit::default();
                let mut session = ResourceSession::open(
                    AuditedRepository {
                        inner: SqliteRepository::open(&database).unwrap(),
                        audit: audit.clone(),
                    },
                    STORE,
                    store_key(),
                    &mut Entropy(0x90),
                )
                .unwrap();
                let mut objects = FileObjectRepository::open(&object_root).unwrap();
                let indexed: Vec<_> = frames
                    .iter()
                    .enumerate()
                    .filter_map(|(index, frame)| {
                        let physical = index < stage || (index == stage && (seam == 1 || after));
                        let indexed = index < stage || (index == stage && seam == 1 && after);
                        assert_eq!(
                            objects.read(frame.id()).unwrap().as_ref(),
                            physical.then_some(*frame)
                        );
                        assert_eq!(
                            session.retention().unwrap().object_state(frame.id()),
                            if indexed {
                                ObjectState::Present
                            } else {
                                ObjectState::Missing
                            }
                        );
                        indexed.then_some(frame.id())
                    })
                    .collect();
                assert_eq!(
                    session
                        .retention()
                        .unwrap()
                        .evaluate(&CanonicalSet::new(indexed.clone()))
                        .unwrap()
                        .objects()
                        .len(),
                    indexed.len(),
                    "cold replay must not restore a runtime lease or save root"
                );
                let checkpoint = session.kernel().unwrap().control_checkpoint();
                let (_source, incoming) = connect(
                    fixtures.sender.kernel().unwrap(),
                    &fixtures.actors[0],
                    session.kernel().unwrap(),
                    &fixtures.actors[1],
                );
                let mut round = open(&mut session, &mut objects, &fixtures, &incoming);
                let mut entropy = Entropy(0xa0);
                let before = audit.commits.get();
                let mut fetched = Vec::new();
                loop {
                    match session
                        .advance_replica_body(&mut objects, &incoming.0, &mut round, &mut entropy)
                        .unwrap()
                    {
                        ReplicaBodyFetchStep::Fetch(id) => {
                            fetched.push(id);
                            let frame = *frames.iter().find(|frame| frame.id() == id).unwrap();
                            assert_eq!(
                                session.supply_replica_body(
                                    &incoming.0,
                                    &mut round,
                                    id,
                                    frame.clone()
                                ),
                                Ok(ReplicaBodyInput::WaitingPublication)
                            );
                        }
                        ReplicaBodyFetchStep::Retained(_) => {}
                        ReplicaBodyFetchStep::Complete => break,
                    }
                }
                let missing: Vec<_> = frames
                    .iter()
                    .map(|frame| frame.id())
                    .filter(|id| !indexed.contains(id))
                    .collect();
                assert_eq!(
                    fetched, missing,
                    "unindexed physical bytes must still be reacquired"
                );
                assert_eq!(audit.commits.get() - before, missing.len());
                session
                    .finish_replica_body_fetch(&objects, &incoming.0, round)
                    .unwrap();
                assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
                assert_eq!(
                    session.kernel().unwrap().retained_fact_count(),
                    fixtures.versions.len() as u64
                );
                assert_eq!(
                    session
                        .retention()
                        .unwrap()
                        .evaluate(&selected(body))
                        .unwrap()
                        .objects()
                        .len(),
                    2
                );
                for frame in &frames {
                    assert_eq!(objects.read(frame.id()).unwrap().as_ref(), Some(*frame));
                }

                let caller = fixtures.actors[1].caller(session.kernel().unwrap());
                let mut read = session
                    .open_file_range(
                        &mut objects,
                        &caller,
                        resource_core::FileReadRequest {
                            target: target(),
                            version: fixtures.versions[0],
                            proofs: &[],
                        },
                        &fixtures.key,
                        0..body.content.length(),
                    )
                    .unwrap();
                let mut bytes = Vec::new();
                loop {
                    match session
                        .read_file_range(&objects, &caller, &mut read)
                        .unwrap()
                    {
                        FileReadStep::Fragment(fragment) => {
                            bytes.extend_from_slice(fragment.as_bytes())
                        }
                        FileReadStep::Progress(_) => {}
                        FileReadStep::Complete => break,
                    }
                }
                assert_eq!(bytes, b"private\0\xff");
                session.finish_file_range(&objects, &caller, read).unwrap();
                let manifest =
                    open_manifest(&body.root, body.content.root(), ManifestPosition::Root).unwrap();
                let ManifestNode::Leaf(chunks) = manifest.node() else {
                    panic!("unexpected crash fixture root")
                };
                let secret = phase_secret(session.kernel().unwrap(), &fixtures.actors[0]);
                assert_no_secrets(
                    &scratch.0,
                    &[
                        store_key().expose_secret(),
                        fixtures.key.expose_secret(),
                        secret.expose_secret(),
                        body.content.root().key().expose_secret(),
                        chunks[0].key().expose_secret(),
                        &bytes,
                    ],
                );
            }
        }
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn replica_body_crash_worker() {
    let root = PathBuf::from(std::env::var_os("NOOSALT_TEST_REPLICA_BODY_ROOT").unwrap());
    let stage: usize = std::env::var("NOOSALT_TEST_REPLICA_BODY_STAGE")
        .unwrap()
        .parse()
        .unwrap();
    let seam: usize = std::env::var("NOOSALT_TEST_REPLICA_BODY_SEAM")
        .unwrap()
        .parse()
        .unwrap();
    let after = std::env::var("NOOSALT_TEST_REPLICA_BODY_AFTER").unwrap() == "1";
    assert!(stage < 2 && seam < 2);
    let fixtures = Fixtures::new();
    let mut session = ResourceSession::open(
        ExitRepository {
            inner: SqliteRepository::open(root.join("repository.sqlite")).unwrap(),
            commits: 0,
            exit: (seam == 1).then_some((stage + 1, after)),
        },
        STORE,
        store_key(),
        &mut Entropy(0x90),
    )
    .unwrap();
    let mut objects = ExitObjects {
        inner: FileObjectRepository::open(root.join("objects")).unwrap(),
        publication_exit: None,
        removal_exit: None,
    };
    let (_source, incoming) = connect(
        fixtures.sender.kernel().unwrap(),
        &fixtures.actors[0],
        session.kernel().unwrap(),
        &fixtures.actors[1],
    );
    let mut round = open(&mut session, &mut objects, &fixtures, &incoming);
    let mut entropy = Entropy(0xa0);
    let mut ordinal = 0;
    loop {
        match session
            .advance_replica_body(&mut objects, &incoming.0, &mut round, &mut entropy)
            .unwrap()
        {
            ReplicaBodyFetchStep::Fetch(id) => {
                let frame = fixtures.object(false, id);
                assert_eq!(
                    session.supply_replica_body(&incoming.0, &mut round, id, frame.clone()),
                    Ok(ReplicaBodyInput::WaitingPublication)
                );
                if seam == 0 && ordinal == stage {
                    objects.publication_exit = Some(after);
                }
            }
            ReplicaBodyFetchStep::Retained(_) => ordinal += 1,
            ReplicaBodyFetchStep::Complete => panic!("crash worker missed the requested exit"),
        }
    }
}
