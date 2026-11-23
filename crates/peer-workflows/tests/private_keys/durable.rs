use std::path::PathBuf;
use std::process::Command;

use local_repository::SqliteRepository;
use protocol_types::codec::{Decoder, SchemaVersion};
use protocol_types::local::{
    LocalPrivateKeyId, LocalRecordBinding, LocalRecordPurpose, RecordRevision,
};
use zeroize::Zeroizing;

use super::*;
use support::durable::{ExitRepository, Scratch, assert_no_secrets};

fn persisted_secret(key: &impl ProtectablePrivateKey) -> Zeroizing<[u8; 32]> {
    let binding = LocalRecordBinding {
        store: STORE,
        record: LocalRecordId::from_bytes([0xef; 32]),
        revision: RecordRevision::FIRST,
        purpose: LocalRecordPurpose::SoftwarePrivateKey,
    };
    let record = key
        .seal_local(&store_key(), binding, &mut Entropy(0x70))
        .unwrap();
    let plaintext = protocol_crypto::open_local_record(&store_key(), binding, &record).unwrap();
    let mut decoder = Decoder::new(plaintext.as_bytes());
    decoder.array(3).unwrap();
    SchemaVersion::decode(&mut decoder).unwrap();
    assert_eq!(
        LocalPrivateKeyId::decode(&mut decoder).unwrap(),
        key.local_key_id()
    );
    let secret = Zeroizing::new(decoder.fixed_bytes().unwrap());
    decoder.finish().unwrap();
    secret
}

#[test]
fn abrupt_exit_never_splits_genesis_from_its_three_private_keys_and_keeps_disk_encrypted() {
    let alice = Actor::new(10);
    let signing = persisted_secret(&alice.device);
    let receiving = persisted_secret(&alice.receiving);
    let management = persisted_secret(&alice.manager);
    for committed in [false, true] {
        let scratch = Scratch::new("private-keys");
        let database = scratch.0.join("repository.sqlite");
        let session = ResourceSession::create(
            SqliteRepository::create(&database).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0xf0),
        )
        .unwrap();
        drop(session);
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "private_keys::durable::private_key_crash_worker",
                "--ignored",
                "--nocapture",
            ])
            .env("NOOSALT_TEST_PRIVATE_KEY_DATABASE", &database)
            .env(
                "NOOSALT_TEST_PRIVATE_KEY_COMMITTED",
                if committed { "1" } else { "0" },
            )
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let mut session = ResourceSession::open(
            SqliteRepository::open(&database).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0x80),
        )
        .unwrap();
        assert_eq!(
            session
                .kernel()
                .unwrap()
                .identity(alice.subject.user)
                .is_ok(),
            committed
        );
        initialize(&mut session, &alice, &mut Entropy(0x90));
        let mut host = ResourceHost::from_session(session);
        host.lock().unwrap();
        let attempt = host.begin_unlock(alice.subject).unwrap();
        host.complete_local_unlock(attempt, store_key(), &mut Entropy(0xa0))
            .unwrap();
        host.with_local_device(|session, caller, signing| {
            let identity = session.kernel()?.identity(alice.subject.user)?;
            let next = DeviceSigningKey::generate(&mut Entropy(0xa1))?;
            let request = SignedRequest::sign(
                Request {
                    scope: ControlScope::User(alice.subject.user),
                    predecessor: identity.current_control()?,
                    term: identity.manager()?.term,
                    requester: identity.current_device(alice.subject.device)?.reference(),
                    nonce: IntentNonce::from_bytes([1; 32]),
                    action: DeviceChanges {
                        enroll: vec![replica_kernel::identity::DeviceRegistration::sign(
                            alice.subject.user,
                            EndpointId::from_bytes([0xa2; 32]),
                            [0xa3; 32],
                            &next,
                        )?],
                        retire: CanonicalSet::new(vec![]),
                        next_manager: None,
                    },
                },
                signing,
            )?;
            session.issue_user_control_with_stored_key(caller, request, &mut Entropy(0xa4))?;
            Ok(())
        })
        .unwrap();
        host.lock().unwrap();
        assert_no_secrets(
            &scratch.0,
            &[
                store_key().expose_secret(),
                &*signing,
                &*receiving,
                &*management,
                &alice.genesis.to_canonical_bytes(),
            ],
        );
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn private_key_crash_worker() {
    let database = PathBuf::from(std::env::var_os("NOOSALT_TEST_PRIVATE_KEY_DATABASE").unwrap());
    let committed = std::env::var("NOOSALT_TEST_PRIVATE_KEY_COMMITTED").unwrap() == "1";
    let mut session = ResourceSession::open(
        ExitRepository {
            inner: SqliteRepository::open(database).unwrap(),
            commits: 0,
            exit: Some((1, committed)),
        },
        STORE,
        store_key(),
        &mut Entropy(0x80),
    )
    .unwrap();
    initialize(&mut session, &Actor::new(10), &mut Entropy(0x50));
    panic!("expected abrupt exit at the original initialization transaction")
}
