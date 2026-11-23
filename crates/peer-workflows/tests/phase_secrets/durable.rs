use std::path::PathBuf;
use std::process::Command;

use local_repository::SqliteRepository;

use super::*;
use support::durable::{ExitRepository, Scratch, assert_no_secrets};

#[test]
fn sqlite_process_exits_keep_material_and_original_observation_together_without_plaintext() {
    let alice = Actor::new(10);
    for committed in [false, true] {
        let scratch = Scratch::new("phase-secret");
        let database = scratch.0.join("repository.sqlite");
        let (mut session, manager) = setup_repository(
            SqliteRepository::create(&database).unwrap(),
            &[&alice],
            0xf0,
        );
        let expected = rotate(&mut session, &alice, &manager, 0x60);
        let caller = alice.caller(session.kernel().unwrap());
        let index = session
            .cache_current_domain_index_key(&caller, DOMAIN, &alice.receiving, &mut Entropy(0x86))
            .unwrap();
        drop(session.into_repository());
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "phase_secrets::durable::phase_secret_crash_worker",
                "--ignored",
                "--nocapture",
            ])
            .env("NOOSALT_TEST_PHASE_DATABASE", &database)
            .env(
                "NOOSALT_TEST_PHASE_COMMITTED",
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
            &mut Entropy(0x90),
        )
        .unwrap();
        let caller = alice.caller(session.kernel().unwrap());
        let handle = session
            .kernel()
            .unwrap()
            .open_phase_secret_handle(&caller, DOMAIN)
            .unwrap();
        let loaded = session.load_phase_secret(&caller, &handle);
        if committed {
            assert_eq!(loaded.unwrap().expose_secret(), &*expected);
            let ready = session.open_crypto_ready(&caller, DOMAIN).unwrap();
            let binding = session.crypto_ready_binding(&ready).unwrap();
            assert_eq!(binding.index, index.binding);
            assert_eq!(
                &binding.phase,
                session
                    .kernel()
                    .unwrap()
                    .phase_secret_binding(&handle)
                    .unwrap()
            );
            session.key_envelope(&ready, alice.subject).unwrap();
            session.index_key_envelope(&ready, alice.subject).unwrap();
        } else {
            assert!(matches!(loaded, Err(IntentError::UnknownPhaseSecret)));
            assert!(matches!(
                session.open_crypto_ready(&caller, DOMAIN),
                Err(IntentError::UnknownPhaseSecret)
            ));
        }
        let status = session
            .cache_current_phase_secret(&caller, DOMAIN, &alice.receiving, &mut Entropy(0x85))
            .unwrap();
        assert_eq!(
            session
                .load_phase_secret(&caller, &handle)
                .unwrap()
                .expose_secret(),
            &*expected
        );
        session.open_crypto_ready(&caller, DOMAIN).unwrap();
        assert_no_secrets(
            &scratch.0,
            &[
                &*expected,
                store_key().expose_secret(),
                &status.binding.to_canonical_bytes(),
                &[0x31; 32],
                &index.binding.to_canonical_bytes(),
            ],
        );
    }
}

#[test]
fn sqlite_pending_material_receipt_keeps_output_closed_across_process_exits() {
    let alice = Actor::new(10);
    for committed in [false, true] {
        let scratch = Scratch::new("pending-phase-secret");
        let database = scratch.0.join("repository.sqlite");
        let (mut session, manager) = setup_repository_ready(
            SqliteRepository::create(&database).unwrap(),
            &[&alice],
            0xf0,
        );
        let expected = pending::pending_rotation(&mut session, &alice, &manager);
        let binding = session
            .kernel()
            .unwrap()
            .phase_material_evidence(&alice.caller(session.kernel().unwrap()), DOMAIN)
            .unwrap()
            .binding
            .clone();
        drop(session.into_repository());
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "phase_secrets::durable::phase_secret_crash_worker",
                "--ignored",
                "--nocapture",
            ])
            .env("NOOSALT_TEST_PHASE_DATABASE", &database)
            .env("NOOSALT_TEST_PHASE_PENDING", "1")
            .env(
                "NOOSALT_TEST_PHASE_COMMITTED",
                if committed { "1" } else { "0" },
            )
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let repository = SqliteRepository::open(&database).unwrap();
        assert_eq!(
            repository.read(material_key(&binding)).unwrap().is_some(),
            committed
        );
        let mut session =
            ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)).unwrap();
        pending::assert_output_blocked(&session, &alice);
        let caller = alice.caller(session.kernel().unwrap());
        if committed {
            session
                .cache_current_phase_material(
                    &caller,
                    DOMAIN,
                    &alice.receiving,
                    &mut FailAfter(0, Entropy(0)),
                )
                .unwrap();
        } else {
            session
                .cache_current_phase_material(&caller, DOMAIN, &alice.receiving, &mut Entropy(0x85))
                .unwrap();
        }
        drop(session.into_repository());
        let session = ResourceSession::open(
            SqliteRepository::open(&database).unwrap(),
            STORE,
            store_key(),
            &mut Entropy(0x91),
        )
        .unwrap();
        pending::assert_output_blocked(&session, &alice);
        assert_no_secrets(
            &scratch.0,
            &[
                &*expected,
                store_key().expose_secret(),
                &binding.to_canonical_bytes(),
            ],
        );
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn phase_secret_crash_worker() {
    let database = PathBuf::from(std::env::var_os("NOOSALT_TEST_PHASE_DATABASE").unwrap());
    let committed = std::env::var("NOOSALT_TEST_PHASE_COMMITTED").unwrap() == "1";
    let repository = ExitRepository {
        inner: SqliteRepository::open(database).unwrap(),
        commits: 0,
        exit: Some((1, committed)),
    };
    let mut session =
        ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)).unwrap();
    let alice = Actor::new(10);
    let caller = alice.caller(session.kernel().unwrap());
    if let Ok(policy) = std::env::var("NOOSALT_TEST_PHASE_POLICY") {
        let bytes: Vec<u8> = policy
            .split(',')
            .map(|byte| byte.parse().unwrap())
            .collect();
        let policy =
            DomainControlId::from_object_id(ObjectId::from_bytes(bytes.try_into().unwrap()));
        session
            .cache_phase_material_at(
                &caller,
                DOMAIN,
                policy,
                &alice.receiving,
                &mut Entropy(0x85),
            )
            .unwrap();
    } else if std::env::var("NOOSALT_TEST_PHASE_PENDING").as_deref() == Ok("1") {
        session
            .cache_current_phase_material(&caller, DOMAIN, &alice.receiving, &mut Entropy(0x85))
            .unwrap();
    } else {
        session
            .cache_current_phase_secret(&caller, DOMAIN, &alice.receiving, &mut Entropy(0x85))
            .unwrap();
    }
    panic!("expected process exit before returning the material status")
}
