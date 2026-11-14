use resource_repository::{FileObjectRepository, SqliteRepository};
use resource_types::codec::WireValue;

use super::*;
use support::durable::{Scratch, assert_no_secrets};
use support::imports::{BYTES, IMPORT, assert_body, drain, handle, index, input};

#[test]
fn locked_host_keeps_the_sqlite_writer_and_encrypted_private_work_across_failed_and_cold_unlocks() {
    let scratch = Scratch::new("host-lifecycle");
    let database = scratch.0.join("repository.sqlite");
    let alice = Actor::new(10);
    let (mut session, _) = setup_repository_ready(
        SqliteRepository::create(&database).unwrap(),
        &[&alice],
        0xf0,
    );
    let key = index();
    let owner = handle(&session, &alice);
    session
        .begin_file_import(&owner, IMPORT, &input(&key), &mut Entropy(0x60))
        .unwrap();
    let receipt = session
        .append_file_import(&owner, IMPORT, 0, BYTES, &mut Entropy(0x61))
        .unwrap();
    assert_eq!(receipt.accepted, BYTES.len());
    let mut host = ResourceHost::from_session(session);
    assert_eq!(host.lock(), Ok(HostLockState::Locked));
    assert!(matches!(
        SqliteRepository::open(&database),
        Err(RepositoryError::Busy)
    ));
    let attempt = host.begin_unlock(alice.subject).unwrap();
    assert!(
        host.complete_unlock(
            attempt,
            LocalStoreKey::from_bytes([0; 32]),
            &alice.device,
            &mut Entropy(0x70)
        )
        .is_err()
    );
    assert_eq!(host.lock_state(), HostLockState::Locked);
    assert!(matches!(
        SqliteRepository::open(&database),
        Err(RepositoryError::Busy)
    ));
    unlock(&mut host, &alice, 0x80);
    let session = host.session().unwrap();
    assert_eq!(
        session.file_import_status(&owner, IMPORT),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    let owner = handle(session, &alice);
    assert_eq!(
        session.file_import_status(&owner, IMPORT).unwrap(),
        receipt.status
    );
    host.lock().unwrap();
    drop(host);
    let mut host = ResourceHost::new(SqliteRepository::open(&database).unwrap(), STORE);
    unlock(&mut host, &alice, 0x90);
    let session = host.session_mut().unwrap();
    let owner = handle(session, &alice);
    assert_eq!(
        session.file_import_status(&owner, IMPORT).unwrap(),
        receipt.status
    );
    session
        .finish_file_import(&owner, IMPORT, &mut Entropy(0xa0))
        .unwrap();
    let mut objects = FileObjectRepository::create(scratch.0.join("objects"), STORE).unwrap();
    drain(session, &mut objects, &owner, &mut Entropy(0xb0));
    assert_body(session, &mut objects, &owner, BYTES);
    host.lock().unwrap();
    assert_no_secrets(
        &scratch.0,
        &[
            BYTES,
            key.expose_secret(),
            store_key().expose_secret(),
            &alice.genesis.to_canonical_bytes(),
        ],
    );
}
