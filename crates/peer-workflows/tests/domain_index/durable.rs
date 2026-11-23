use std::path::PathBuf;
use std::process::Command;

use local_repository::SqliteRepository;

use super::*;
use support::durable::{ExitRepository, Scratch, assert_no_secrets};

#[test]
fn sqlite_process_exits_keep_initial_generation_or_receipt_atomic_without_plaintext() {
    let alice = Actor::new(10);
    for creation in [false, true] {
        for committed in [false, true] {
            let scratch = Scratch::new("domain-index");
            let database = scratch.0.join("repository.sqlite");
            let mut session = initialize(SqliteRepository::create(&database).unwrap(), &[&alice]);
            let index = DomainIndexKey::generate(DOMAIN, &mut Entropy(0x31)).unwrap();
            let (genesis, manager) = genesis(&session, &alice, &index);
            if !creation {
                session
                    .apply_control(
                        ControlTransition::CreateDomain(Box::new(genesis.clone())),
                        &mut Entropy(0x50),
                    )
                    .unwrap();
                distribute(&mut session, &alice, &manager, &index, 0x60);
            }
            drop(session.into_repository());
            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "domain_index::durable::domain_index_crash_worker",
                    "--ignored",
                    "--nocapture",
                ])
                .env("NOOSALT_TEST_INDEX_DATABASE", &database)
                .env(
                    "NOOSALT_TEST_INDEX_CREATION",
                    if creation { "1" } else { "0" },
                )
                .env(
                    "NOOSALT_TEST_INDEX_COMMITTED",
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
            if creation && !committed {
                assert!(session.kernel().unwrap().authority(DOMAIN).is_err());
            } else {
                let handle = session
                    .kernel()
                    .unwrap()
                    .open_domain_index_handle(&caller, DOMAIN)
                    .unwrap();
                let material = session.load_domain_index_key(&caller, &handle);
                if committed {
                    assert_eq!(material.unwrap().expose_secret(), index.expose_secret());
                } else {
                    assert!(matches!(material, Err(IntentError::UnknownDomainIndexKey)));
                }
            }
            let status = if creation {
                session.create_domain_with_index(&caller, &genesis, &index, &mut Entropy(0x80))
            } else {
                session.cache_current_domain_index_key(
                    &caller,
                    DOMAIN,
                    &alice.receiving,
                    &mut Entropy(0x80),
                )
            }
            .unwrap();
            assert_eq!(
                load(&session, &alice, DOMAIN).expose_secret(),
                index.expose_secret()
            );
            assert_no_secrets(
                &scratch.0,
                &[
                    index.expose_secret(),
                    store_key().expose_secret(),
                    &status.binding.to_canonical_bytes(),
                ],
            );
        }
    }
}

#[test]
#[ignore = "subprocess helper exits without destructors"]
fn domain_index_crash_worker() {
    let database = PathBuf::from(std::env::var_os("NOOSALT_TEST_INDEX_DATABASE").unwrap());
    let creation = std::env::var("NOOSALT_TEST_INDEX_CREATION").unwrap() == "1";
    let committed = std::env::var("NOOSALT_TEST_INDEX_COMMITTED").unwrap() == "1";
    let repository = ExitRepository {
        inner: SqliteRepository::open(database).unwrap(),
        commits: 0,
        exit: Some((1, committed)),
    };
    let mut session =
        ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)).unwrap();
    let alice = Actor::new(10);
    let caller = alice.caller(session.kernel().unwrap());
    if creation {
        let index = DomainIndexKey::generate(DOMAIN, &mut Entropy(0x31)).unwrap();
        let (genesis, _) = genesis(&session, &alice, &index);
        session
            .create_domain_with_index(&caller, &genesis, &index, &mut Entropy(0x80))
            .unwrap();
    } else {
        session
            .cache_current_domain_index_key(&caller, DOMAIN, &alice.receiving, &mut Entropy(0x80))
            .unwrap();
    }
    panic!("expected process exit before acknowledging index material")
}
