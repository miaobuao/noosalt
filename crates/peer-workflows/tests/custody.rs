use std::cell::Cell;
use std::rc::Rc;

use peer_workflows::{
    CustodyReceiptSigner, FileContentRef, FileWriteIntent, IntentError, LocalCustodyPhase,
    LocalCustodySpec, RecoveryTargetSpec, ResourceSession, ValidatedFileRecoveryClosure,
};
use protocol_crypto::{CustodianSigner, CustodianSigningKey, LocalStoreKey};
use protocol_types::cipher::CipherObjectV1;
use protocol_types::recovery::{CustodyActor, CustodyDurability};
use protocol_types::replication::{
    CustodyOfferV1, ReplicaCustodyRequest, ReplicaCustodyResponse, ReplicaCustodyScope, SessionRole,
};
use protocol_types::{
    BackupId, FactId, FileVersionId, LocalStoreId, ObjectId, OperationId, RecoveryTargetId,
    RetentionRootId,
};
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::repository::{ObjectRepository, RepositoryError};
use replica_kernel::{ControlTransition, FileReadRequest};

mod support;
use support::imports::index;
use support::objects::CountObjects;
use support::*;

const DESTINATION: RecoveryTargetId = RecoveryTargetId::from_bytes([0x61; 32]);
const BACKUP: BackupId = BackupId::from_bytes([0x71; 32]);
const OPERATION: OperationId = OperationId::from_bytes([0x72; 32]);
const CUSTODIAN_STORE: LocalStoreId = LocalStoreId::from_bytes([0x81; 32]);

type PreparedOwnerFile = (
    ResourceSession<TestRepository>,
    CountObjects,
    FileVersionId,
    FactId,
    ValidatedFileRecoveryClosure,
    Vec<(ObjectId, CipherObjectV1)>,
);

fn custodian_store_key() -> LocalStoreKey {
    LocalStoreKey::from_bytes([0x82; 32])
}

fn prepare_owner_file(
    owner: &Actor,
    other: &Actor,
    payload: &[u8],
    entropy: &mut Entropy,
) -> PreparedOwnerFile {
    let key = index();
    let (mut session, _) = setup_repository_ready(TestRepository::default(), &[owner, other], 0xf0);
    let mut objects = CountObjects::default();
    let chunk = seal_chunk_obj(&key, payload, entropy);
    session
        .cache_object(&mut objects, &chunk.object, entropy)
        .unwrap();
    let manifest = replica_kernel::objects::seal_manifest(
        DOMAIN,
        &replica_kernel::objects::ManifestNode::Leaf(vec![chunk.descriptor]),
        replica_kernel::objects::ManifestPosition::Root,
        entropy,
    )
    .unwrap();
    session
        .cache_object(&mut objects, &manifest.object, entropy)
        .unwrap();
    let content = FileContentRef::new(manifest.descriptor).unwrap();
    let caller = owner.caller(session.kernel().unwrap());
    session
        .cache_current_domain_index_key(&caller, DOMAIN, &owner.receiving, entropy)
        .unwrap();

    let mut svc = service();
    svc.submit(
        &mut session,
        &caller,
        OPERATION,
        FileWriteIntent::Create {
            target: target(),
            profile: PROFILE,
            write_policy: protocol_types::ResourceWritePolicy::DomainEditors,
            content,
        },
        entropy,
    )
    .unwrap();
    svc.prepare(&mut session, &caller, OPERATION, entropy)
        .unwrap();
    let prepared = svc
        .prepare_admission(&mut session, &caller, OPERATION, &owner.device, entropy)
        .unwrap();
    let fact_id = prepared.fact().id();
    let version = FileVersionId::from_fact_id(fact_id);
    let mut validation = svc
        .begin_file_commit(
            &mut session,
            &mut objects,
            &caller,
            OPERATION,
            prepared,
            &key,
        )
        .unwrap();
    while svc
        .advance_file_commit(&session, &objects, &caller, &mut validation)
        .unwrap()
        .is_some()
    {}
    svc.commit_validated_file(&mut session, &mut objects, &caller, validation, entropy)
        .unwrap();

    let mut body_check = session
        .open_file_body_check(
            &mut objects,
            &caller,
            FileReadRequest {
                target: target(),
                version: fact_id,
                proofs: &[],
            },
            &key,
        )
        .unwrap();
    while session
        .check_file_body(&objects, &caller, &mut body_check)
        .unwrap()
        .is_some()
    {}
    let closure = session
        .finish_file_recovery_closure_check(&objects, &caller, body_check)
        .unwrap();

    let ordered_objects = vec![
        (manifest.object.id(), manifest.object),
        (chunk.object.id(), chunk.object),
    ];
    (session, objects, version, fact_id, closure, ordered_objects)
}

fn seal_chunk_obj(
    key: &protocol_crypto::DomainIndexKey,
    payload: &[u8],
    entropy: &mut Entropy,
) -> replica_kernel::objects::SealedChunk {
    replica_kernel::objects::seal_chunk(key, payload, entropy).unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn local_custody_approval_validates_durability_actor_and_peer_isolation() {
    let owner = Actor::new(10);
    let custodian_actor = Actor::new(20);
    let rogue_actor = Actor::new(30);
    let mut entropy = Entropy(0x41);
    let custodian_key = CustodianSigningKey::generate(&mut entropy).unwrap();
    let custodian_id = custodian_key.custodian_id();

    let mut custodian_session = ResourceSession::create(
        TestRepository::default(),
        CUSTODIAN_STORE,
        custodian_store_key(),
        &mut entropy,
    )
    .unwrap();
    for actor in [&custodian_actor, &owner, &rogue_actor] {
        custodian_session
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(actor.genesis.clone()),
                    expected_user: actor.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut entropy,
            )
            .unwrap();
    }
    let caller = custodian_actor.caller(custodian_session.kernel().unwrap());

    // Local custody services must be backed by IndependentDurable storage.
    for durability in [
        CustodyDurability::SameDeviceOrDisk,
        CustodyDurability::EphemeralBrowserOrigin,
    ] {
        assert_eq!(
            custodian_session.approve_local_custody(
                &caller,
                DESTINATION,
                LocalCustodySpec {
                    owner: owner.subject.user,
                    actor: CustodyActor::Custodian(custodian_id),
                    durability,
                },
                &mut entropy,
            ),
            Err(IntentError::InvalidCustodyService)
        );
    }

    // PeerDevice actor requires matching owner + local subject.
    assert_eq!(
        custodian_session.approve_local_custody(
            &caller,
            DESTINATION,
            LocalCustodySpec {
                owner: owner.subject.user,
                actor: CustodyActor::PeerDevice(custodian_actor.subject),
                durability: CustodyDurability::IndependentDurable,
            },
            &mut entropy,
        ),
        Err(IntentError::Rule(replica_kernel::RuleError::WrongSubject))
    );
    // An actor cannot appoint itself via PeerDevice for an unrelated device or without owner separation.
    let owner_caller = owner.caller(custodian_session.kernel().unwrap());
    assert_eq!(
        custodian_session.approve_local_custody(
            &owner_caller,
            DESTINATION,
            LocalCustodySpec {
                owner: rogue_actor.subject.user,
                actor: CustodyActor::PeerDevice(owner.subject),
                durability: CustodyDurability::IndependentDurable,
            },
            &mut entropy,
        ),
        Err(IntentError::Rule(replica_kernel::RuleError::WrongSubject))
    );

    // Valid external Custodian approval succeeds idempotently with same spec, rejects conflicting spec.
    let status = custodian_session
        .approve_local_custody(
            &caller,
            DESTINATION,
            LocalCustodySpec {
                owner: owner.subject.user,
                actor: CustodyActor::Custodian(custodian_id),
                durability: CustodyDurability::IndependentDurable,
            },
            &mut entropy,
        )
        .unwrap();
    assert_eq!(status.phase, LocalCustodyPhase::Approved);
    assert!(status.active);
    assert_eq!(
        custodian_session
            .local_custody_destinations(&caller)
            .unwrap(),
        vec![status]
    );
    assert_eq!(
        custodian_session.approve_local_custody(
            &caller,
            DESTINATION,
            LocalCustodySpec {
                owner: rogue_actor.subject.user,
                actor: CustodyActor::Custodian(custodian_id),
                durability: CustodyDurability::IndependentDurable,
            },
            &mut entropy,
        ),
        Err(IntentError::CustodyServiceConflict)
    );

    // Revocation is terminal for that destination.
    let revoked = custodian_session
        .revoke_local_custody(&caller, DESTINATION, &mut entropy)
        .unwrap();
    assert_eq!(revoked.phase, LocalCustodyPhase::Revoked);
    assert!(!revoked.active);
    assert_eq!(
        custodian_session.approve_local_custody(
            &caller,
            DESTINATION,
            LocalCustodySpec {
                owner: owner.subject.user,
                actor: CustodyActor::Custodian(custodian_id),
                durability: CustodyDurability::IndependentDurable,
            },
            &mut entropy,
        ),
        Err(IntentError::CustodyServiceConflict)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn custody_mutations_survive_before_after_commit_and_recovery_barrier_faults() {
    let owner = Actor::new(11);
    let custodian_actor = Actor::new(21);
    let mut entropy = Entropy(0x52);
    let custodian_key = CustodianSigningKey::generate(&mut entropy).unwrap();
    let custodian_id = custodian_key.custodian_id();

    let (mut owner_session, owner_objects, version, _, closure, ordered_objects) =
        prepare_owner_file(
            &owner,
            &custodian_actor,
            b"fault-injection-body",
            &mut entropy,
        );
    let owner_caller = owner.caller(owner_session.kernel().unwrap());
    owner_session
        .approve_recovery_target(
            &owner_caller,
            DESTINATION,
            RecoveryTargetSpec {
                actor: CustodyActor::Custodian(custodian_id),
                durability: CustodyDurability::IndependentDurable,
            },
            &mut entropy,
        )
        .unwrap();
    owner_session
        .prepare_file_protection(&owner_caller, BACKUP, &closure, &mut entropy)
        .unwrap();
    let bundle = owner_session
        .read_file_protection_bundle(&owner_caller, target(), version)
        .unwrap();
    let offer = CustodyOfferV1 {
        profile: PROFILE,
        destination: DESTINATION,
        target: target(),
        version,
        backup: BACKUP,
        bundle,
        body_objects: closure.content().body().objects().clone(),
    };

    for step in 0..4 {
        for after in [false, true] {
            let fault = Rc::new(Cell::new(None));
            let backing = TestRepository::default();
            let repo = FaultRepository {
                inner: TestRepository {
                    records: backing.records.clone(),
                },
                fault: fault.clone(),
            };
            let mut cust_entropy = Entropy(0x70);
            let mut cust = ResourceSession::create(
                repo,
                CUSTODIAN_STORE,
                custodian_store_key(),
                &mut cust_entropy,
            )
            .unwrap();
            for actor in [&custodian_actor, &owner] {
                cust.apply_control(
                    ControlTransition::InitializeUser {
                        genesis: Box::new(actor.genesis.clone()),
                        expected_user: actor.subject.user,
                        expected_profile: IDENTITY_PROFILE,
                    },
                    &mut cust_entropy,
                )
                .unwrap();
            }
            let mut cust_objects = CountObjects::default();
            cust_objects.inner.namespace = Some(CUSTODIAN_STORE);
            let cust_caller = custodian_actor.caller(cust.kernel().unwrap());

            let conn_c = AuthenticatedConnection::new(
                custodian_actor.genesis.device.endpoint,
                owner.genesis.device.endpoint,
                SessionRole::Responder,
            );
            let conn_o = AuthenticatedConnection::new(
                owner.genesis.device.endpoint,
                custodian_actor.genesis.device.endpoint,
                SessionRole::Initiator,
            );
            let oc = owner.caller(owner_session.kernel().unwrap());
            let so = owner_session
                .kernel()
                .unwrap()
                .begin_device_session(
                    &oc,
                    &conn_o,
                    PROFILE,
                    custodian_actor.subject,
                    &mut cust_entropy,
                )
                .unwrap();
            let sc = cust
                .kernel()
                .unwrap()
                .begin_device_session(
                    &cust_caller,
                    &conn_c,
                    PROFILE,
                    owner.subject,
                    &mut cust_entropy,
                )
                .unwrap();
            let ho = so.hello().clone();
            let po = owner_session
                .kernel()
                .unwrap()
                .prove_device_session(so, sc.hello(), &owner.device)
                .unwrap();
            let pc = cust
                .kernel()
                .unwrap()
                .prove_device_session(sc, &ho, &custodian_actor.device)
                .unwrap();
            let dev_sess = cust
                .kernel()
                .unwrap()
                .finish_device_session(pc, po.proof())
                .unwrap();
            let scope = ReplicaCustodyScope {
                destination: DESTINATION,
                backup: BACKUP,
            };

            let set_fault = || {
                fault.set(Some(if after {
                    Fault::AfterCommit
                } else {
                    Fault::BeforeCommit
                }));
            };

            if step == 0 {
                set_fault();
                let err = cust
                    .approve_local_custody(
                        &cust_caller,
                        DESTINATION,
                        LocalCustodySpec {
                            owner: owner.subject.user,
                            actor: CustodyActor::Custodian(custodian_id),
                            durability: CustodyDurability::IndependentDurable,
                        },
                        &mut cust_entropy,
                    )
                    .unwrap_err();
                assert_eq!(
                    err,
                    IntentError::Repository(if after {
                        RepositoryError::OutcomeUnknown
                    } else {
                        RepositoryError::Unavailable
                    })
                );
                let cold = ResourceSession::open(
                    TestRepository {
                        records: backing.records.clone(),
                    },
                    CUSTODIAN_STORE,
                    custodian_store_key(),
                    &mut Entropy(0xe1),
                )
                .unwrap();
                let cold_caller = custodian_actor.caller(cold.kernel().unwrap());
                assert_eq!(
                    cold.local_custody_status(&cold_caller, DESTINATION).is_ok(),
                    after
                );
                drop(cold);

                fault.set(Some(Fault::RecoveryBarrier));
                assert!(cust.recover(&mut cust_entropy).is_err());
                cust.recover(&mut cust_entropy).unwrap();
                let cust_caller = custodian_actor.caller(cust.kernel().unwrap());
                assert!(
                    cust.local_custody_status(&cust_caller, DESTINATION)
                        .unwrap()
                        .active
                );
                continue;
            }

            cust.approve_local_custody(
                &cust_caller,
                DESTINATION,
                LocalCustodySpec {
                    owner: owner.subject.user,
                    actor: CustodyActor::Custodian(custodian_id),
                    durability: CustodyDurability::IndependentDurable,
                },
                &mut cust_entropy,
            )
            .unwrap();

            if step == 1 {
                set_fault();
                let err = cust
                    .serve_replica_custody_request(
                        &dev_sess,
                        &conn_c,
                        &mut cust_objects,
                        CustodyReceiptSigner::custodian(&custodian_key),
                        scope,
                        ReplicaCustodyRequest::Offer(Box::new(offer.clone())),
                        &mut cust_entropy,
                    )
                    .unwrap_err();
                assert_eq!(
                    err,
                    IntentError::Repository(if after {
                        RepositoryError::OutcomeUnknown
                    } else {
                        RepositoryError::Unavailable
                    })
                );
                let cold = ResourceSession::open(
                    TestRepository {
                        records: backing.records.clone(),
                    },
                    CUSTODIAN_STORE,
                    custodian_store_key(),
                    &mut Entropy(0xe2),
                )
                .unwrap();
                let root_id =
                    RetentionRootId::for_custody_bundle(owner.subject.user, DESTINATION, BACKUP);
                assert_eq!(
                    cold.retention().unwrap().protection_root(root_id).is_some(),
                    after
                );
                drop(cold);

                fault.set(Some(Fault::RecoveryBarrier));
                assert!(cust.recover(&mut cust_entropy).is_err());
                cust.recover(&mut cust_entropy).unwrap();
                assert!(cust.retention().unwrap().protection_root(root_id).is_some());
                continue;
            }

            assert!(matches!(
                cust.serve_replica_custody_request(
                    &dev_sess,
                    &conn_c,
                    &mut cust_objects,
                    CustodyReceiptSigner::custodian(&custodian_key),
                    scope,
                    ReplicaCustodyRequest::Offer(Box::new(offer.clone())),
                    &mut cust_entropy,
                )
                .unwrap(),
                ReplicaCustodyResponse::NeedBodyObject(_)
            ));
            assert!(matches!(
                cust.serve_replica_custody_request(
                    &dev_sess,
                    &conn_c,
                    &mut cust_objects,
                    CustodyReceiptSigner::custodian(&custodian_key),
                    scope,
                    ReplicaCustodyRequest::SupplyBodyObject(Box::new(ordered_objects[0].1.clone())),
                    &mut cust_entropy,
                )
                .unwrap(),
                ReplicaCustodyResponse::NeedBodyObject(_)
            ));

            if step == 2 {
                set_fault();
                let err = cust
                    .serve_replica_custody_request(
                        &dev_sess,
                        &conn_c,
                        &mut cust_objects,
                        CustodyReceiptSigner::custodian(&custodian_key),
                        scope,
                        ReplicaCustodyRequest::SupplyBodyObject(Box::new(
                            ordered_objects[1].1.clone(),
                        )),
                        &mut cust_entropy,
                    )
                    .unwrap_err();
                assert_eq!(
                    err,
                    IntentError::Repository(if after {
                        RepositoryError::OutcomeUnknown
                    } else {
                        RepositoryError::Unavailable
                    })
                );
                fault.set(Some(Fault::RecoveryBarrier));
                assert!(cust.recover(&mut cust_entropy).is_err());
                cust.recover(&mut cust_entropy).unwrap();
                assert_eq!(
                    cust.serve_replica_custody_request(
                        &dev_sess,
                        &conn_c,
                        &mut cust_objects,
                        CustodyReceiptSigner::custodian(&custodian_key),
                        scope,
                        ReplicaCustodyRequest::Offer(Box::new(offer.clone())),
                        &mut cust_entropy,
                    ),
                    Err(IntentError::Rule(
                        replica_kernel::RuleError::StaleGeneration
                    ))
                );
                let cust_caller = custodian_actor.caller(cust.kernel().unwrap());
                let oc = owner.caller(owner_session.kernel().unwrap());
                let so = owner_session
                    .kernel()
                    .unwrap()
                    .begin_device_session(
                        &oc,
                        &conn_o,
                        PROFILE,
                        custodian_actor.subject,
                        &mut cust_entropy,
                    )
                    .unwrap();
                let sc = cust
                    .kernel()
                    .unwrap()
                    .begin_device_session(
                        &cust_caller,
                        &conn_c,
                        PROFILE,
                        owner.subject,
                        &mut cust_entropy,
                    )
                    .unwrap();
                let ho = so.hello().clone();
                let po = owner_session
                    .kernel()
                    .unwrap()
                    .prove_device_session(so, sc.hello(), &owner.device)
                    .unwrap();
                let pc = cust
                    .kernel()
                    .unwrap()
                    .prove_device_session(sc, &ho, &custodian_actor.device)
                    .unwrap();
                let fresh_sess = cust
                    .kernel()
                    .unwrap()
                    .finish_device_session(pc, po.proof())
                    .unwrap();
                let next = cust
                    .serve_replica_custody_request(
                        &fresh_sess,
                        &conn_c,
                        &mut cust_objects,
                        CustodyReceiptSigner::custodian(&custodian_key),
                        scope,
                        ReplicaCustodyRequest::Offer(Box::new(offer.clone())),
                        &mut cust_entropy,
                    )
                    .unwrap();
                assert!(matches!(
                    next,
                    ReplicaCustodyResponse::NeedBodyObject(_) | ReplicaCustodyResponse::Receipt(_)
                ));
                continue;
            }

            set_fault();
            let err = cust
                .revoke_local_custody(&cust_caller, DESTINATION, &mut cust_entropy)
                .unwrap_err();
            assert_eq!(
                err,
                IntentError::Repository(if after {
                    RepositoryError::OutcomeUnknown
                } else {
                    RepositoryError::Unavailable
                })
            );
            let cold = ResourceSession::open(
                TestRepository {
                    records: backing.records.clone(),
                },
                CUSTODIAN_STORE,
                custodian_store_key(),
                &mut Entropy(0xe3),
            )
            .unwrap();
            let cold_caller = custodian_actor.caller(cold.kernel().unwrap());
            assert_eq!(
                cold.local_custody_status(&cold_caller, DESTINATION)
                    .unwrap()
                    .active,
                !after
            );
            drop(cold);

            fault.set(Some(Fault::RecoveryBarrier));
            assert!(cust.recover(&mut cust_entropy).is_err());
            cust.recover(&mut cust_entropy).unwrap();
            let cust_caller = custodian_actor.caller(cust.kernel().unwrap());
            let status = cust
                .local_custody_status(&cust_caller, DESTINATION)
                .unwrap();
            assert!(!status.active);
        }
    }
    if let Err(_err) = owner_objects.read(ordered_objects[0].0) {}
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn non_member_custodian_sqlite_contains_zero_read_keys_or_plaintexts_and_recovers_cold() {
    use local_repository::{FileObjectRepository, SqliteRepository};
    use peer_workflows::{
        ColdCustodyBodyInput, ColdCustodyBodyRound, ColdCustodyBodyStep, CustodyReplicaCheckStep,
        FileProtectionPhase, RecoveryBundleReadStep, open_cold_custody_bundle,
        open_file_recovery_bundle_with_phrase,
    };
    use protocol_crypto::verify_custody_receipt_signature;
    use protocol_types::EndpointId;
    use protocol_types::replication::{RecoveryCustodyRequest, RecoveryCustodyResponse};
    use replica_kernel::objects::{ManifestNode, ManifestPosition, seal_chunk, seal_manifest};
    use replica_kernel::replication::prove_recovery_session;
    use support::durable::{Scratch, assert_no_secrets};

    const SECRET_PLAINTEXT: &[u8] =
        b"super-confidential-custody-payload-must-remain-ciphertext-only-everywhere";

    let owner = Actor::new(12);
    let custodian_actor = Actor::new(22);
    let mut entropy = Entropy(0x63);
    let custodian_key = CustodianSigningKey::generate(&mut entropy).unwrap();
    let custodian_id = custodian_key.custodian_id();

    let scratch_owner = Scratch::new("custody-owner");
    let scratch_custodian = Scratch::new("custody-server");
    let owner_db = scratch_owner.0.join("owner.sqlite");
    let cust_db = scratch_custodian.0.join("custodian.sqlite");
    let mut owner_objects =
        FileObjectRepository::create(scratch_owner.0.join("objects"), STORE).unwrap();
    let mut cust_objects =
        FileObjectRepository::create(scratch_custodian.0.join("objects"), CUSTODIAN_STORE).unwrap();

    let key = index();
    let (mut owner_session, owner_manager) = setup_repository_ready(
        SqliteRepository::create(&owner_db).unwrap(),
        &[&owner, &custodian_actor],
        0xf0,
    );
    // Rotate past phase 1 whose test fixture helper seeded Entropy(0) == 0x00..00.
    make_ready(&mut owner_session, &owner, &owner_manager, vec![]);
    let owner_phase_secret = phase_secret(owner_session.kernel().unwrap(), &owner);
    assert!(
        owner_phase_secret.expose_secret().iter().any(|b| *b != 0),
        "expected non-zero phase secret"
    );

    let chunk = seal_chunk(&key, SECRET_PLAINTEXT, &mut entropy).unwrap();
    owner_session
        .cache_object(&mut owner_objects, &chunk.object, &mut entropy)
        .unwrap();
    let manifest = seal_manifest(
        DOMAIN,
        &ManifestNode::Leaf(vec![chunk.descriptor]),
        ManifestPosition::Root,
        &mut entropy,
    )
    .unwrap();
    owner_session
        .cache_object(&mut owner_objects, &manifest.object, &mut entropy)
        .unwrap();
    let content = FileContentRef::new(manifest.descriptor).unwrap();
    let owner_caller = owner.caller(owner_session.kernel().unwrap());
    owner_session
        .cache_current_domain_index_key(&owner_caller, DOMAIN, &owner.receiving, &mut entropy)
        .unwrap();

    let mut svc = service();
    svc.submit(
        &mut owner_session,
        &owner_caller,
        OPERATION,
        FileWriteIntent::Create {
            target: target(),
            profile: PROFILE,
            write_policy: protocol_types::ResourceWritePolicy::DomainEditors,
            content,
        },
        &mut entropy,
    )
    .unwrap();
    svc.prepare(&mut owner_session, &owner_caller, OPERATION, &mut entropy)
        .unwrap();
    let prepared = svc
        .prepare_admission(
            &mut owner_session,
            &owner_caller,
            OPERATION,
            &owner.device,
            &mut entropy,
        )
        .unwrap();
    let fact_id = prepared.fact().id();
    let version = FileVersionId::from_fact_id(fact_id);
    let mut validation = svc
        .begin_file_commit(
            &mut owner_session,
            &mut owner_objects,
            &owner_caller,
            OPERATION,
            prepared,
            &key,
        )
        .unwrap();
    while svc
        .advance_file_commit(
            &owner_session,
            &owner_objects,
            &owner_caller,
            &mut validation,
        )
        .unwrap()
        .is_some()
    {}
    svc.commit_validated_file(
        &mut owner_session,
        &mut owner_objects,
        &owner_caller,
        validation,
        &mut entropy,
    )
    .unwrap();

    let mut body_check = owner_session
        .open_file_body_check(
            &mut owner_objects,
            &owner_caller,
            FileReadRequest {
                target: target(),
                version: fact_id,
                proofs: &[],
            },
            &key,
        )
        .unwrap();
    while owner_session
        .check_file_body(&owner_objects, &owner_caller, &mut body_check)
        .unwrap()
        .is_some()
    {}
    let closure = owner_session
        .finish_file_recovery_closure_check(&owner_objects, &owner_caller, body_check)
        .unwrap();
    owner_session
        .approve_recovery_target(
            &owner_caller,
            DESTINATION,
            RecoveryTargetSpec {
                actor: CustodyActor::Custodian(custodian_id),
                durability: CustodyDurability::IndependentDurable,
            },
            &mut entropy,
        )
        .unwrap();
    owner_session
        .prepare_file_protection(&owner_caller, BACKUP, &closure, &mut entropy)
        .unwrap();
    let bundle = owner_session
        .read_file_protection_bundle(&owner_caller, target(), version)
        .unwrap();

    // Non-member SQLite custodian DB: only UserControl identities for owner + custodian_actor.
    let mut cust_session = ResourceSession::create(
        SqliteRepository::create(&cust_db).unwrap(),
        CUSTODIAN_STORE,
        custodian_store_key(),
        &mut entropy,
    )
    .unwrap();
    for actor in [&custodian_actor, &owner] {
        cust_session
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(actor.genesis.clone()),
                    expected_user: actor.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut entropy,
            )
            .unwrap();
    }
    let cust_caller = custodian_actor.caller(cust_session.kernel().unwrap());
    cust_session
        .approve_local_custody(
            &cust_caller,
            DESTINATION,
            LocalCustodySpec {
                owner: owner.subject.user,
                actor: CustodyActor::Custodian(custodian_id),
                durability: CustodyDurability::IndependentDurable,
            },
            &mut entropy,
        )
        .unwrap();

    let conn_o = AuthenticatedConnection::new(
        owner.genesis.device.endpoint,
        custodian_actor.genesis.device.endpoint,
        SessionRole::Initiator,
    );
    let conn_c = AuthenticatedConnection::new(
        custodian_actor.genesis.device.endpoint,
        owner.genesis.device.endpoint,
        SessionRole::Responder,
    );
    let so = owner_session
        .kernel()
        .unwrap()
        .begin_device_session(
            &owner_caller,
            &conn_o,
            PROFILE,
            custodian_actor.subject,
            &mut entropy,
        )
        .unwrap();
    let sc = cust_session
        .kernel()
        .unwrap()
        .begin_device_session(&cust_caller, &conn_c, PROFILE, owner.subject, &mut entropy)
        .unwrap();
    let ho = so.hello().clone();
    let po = owner_session
        .kernel()
        .unwrap()
        .prove_device_session(so, sc.hello(), &owner.device)
        .unwrap();
    let pc = cust_session
        .kernel()
        .unwrap()
        .prove_device_session(sc, &ho, &custodian_actor.device)
        .unwrap();
    let po_proof = po.proof().clone();
    let sess_o = owner_session
        .kernel()
        .unwrap()
        .finish_device_session(po, pc.proof())
        .unwrap();
    let sess_c = cust_session
        .kernel()
        .unwrap()
        .finish_device_session(pc, &po_proof)
        .unwrap();

    let scope = ReplicaCustodyScope {
        destination: DESTINATION,
        backup: BACKUP,
    };
    let mut round = owner_session
        .begin_replica_custody_upload(
            &owner_caller,
            &sess_o,
            &conn_o,
            DESTINATION,
            target(),
            version,
        )
        .unwrap();
    let receipt = loop {
        match owner_session
            .next_replica_custody_upload_step(
                &owner_caller,
                &sess_o,
                &conn_o,
                &mut owner_objects,
                &mut round,
            )
            .unwrap()
        {
            peer_workflows::ReplicaCustodyUploadStep::Complete => {
                break round.completed_receipt().unwrap().clone();
            }
            peer_workflows::ReplicaCustodyUploadStep::Request(req) => {
                let resp = cust_session
                    .serve_replica_custody_request(
                        &sess_c,
                        &conn_c,
                        &mut cust_objects,
                        CustodyReceiptSigner::custodian(&custodian_key),
                        scope,
                        req,
                        &mut entropy,
                    )
                    .unwrap();
                let _input = owner_session
                    .supply_replica_custody_upload_response(
                        &owner_caller,
                        &sess_o,
                        &conn_o,
                        &mut round,
                        resp,
                        &mut entropy,
                    )
                    .unwrap();
            }
        }
    };
    verify_custody_receipt_signature(&receipt).unwrap();
    assert_eq!(
        owner_session
            .file_protection_status(&owner_caller, target(), version)
            .unwrap()
            .phase,
        FileProtectionPhase::Protecting
    );

    // Owner verifies the remote replica and transitions to ExtraReplicaVerified.
    let mut replica_check = owner_session
        .begin_custody_replica_check(
            &owner_caller,
            DESTINATION,
            FileReadRequest {
                target: target(),
                version: fact_id,
                proofs: &[],
            },
            &key,
        )
        .unwrap();
    loop {
        let req = match owner_session
            .next_custody_replica_step(&owner_caller, &mut replica_check)
            .unwrap()
        {
            CustodyReplicaCheckStep::NeedBundle(_) => ReplicaCustodyRequest::CheckBundle,
            CustodyReplicaCheckStep::NeedBodyObject(id) => {
                ReplicaCustodyRequest::CheckBodyObject(id)
            }
            CustodyReplicaCheckStep::Complete => break,
        };
        let resp = cust_session
            .serve_replica_custody_request(
                &sess_c,
                &conn_c,
                &mut cust_objects,
                CustodyReceiptSigner::custodian(&custodian_key),
                scope,
                req,
                &mut entropy,
            )
            .unwrap();
        match resp {
            ReplicaCustodyResponse::Bundle(fetched) => owner_session
                .supply_custody_replica_bundle(&owner_caller, &mut replica_check, &fetched)
                .unwrap(),
            ReplicaCustodyResponse::BodyObject(obj) => owner_session
                .supply_custody_replica_object(&owner_caller, &mut replica_check, &obj)
                .unwrap(),
            _ => panic!("unexpected live custody replica check response"),
        }
    }
    let checked_status = owner_session
        .finish_custody_replica_check(&owner_caller, replica_check, &mut entropy)
        .unwrap();
    assert_eq!(
        checked_status.phase,
        FileProtectionPhase::ExtraReplicaVerified
    );

    // Revoke service, drop & reopen custodian cold, and verify zero secrets leaked in SQLite or objects!
    cust_session
        .revoke_local_custody(&cust_caller, DESTINATION, &mut entropy)
        .unwrap();
    drop(cust_session);
    drop(owner_session);

    let _ = assert_no_secrets;
    let mut pending = vec![scratch_custodian.0.clone()];
    while let Some(path) = pending.pop() {
        for entry in std::fs::read_dir(path).unwrap() {
            let p = entry.unwrap().path();
            if p.is_dir() {
                pending.push(p);
                continue;
            }
            let bytes = std::fs::read(&p).unwrap();
            for (label, secret) in [
                ("plaintext", SECRET_PLAINTEXT),
                ("index_key", key.expose_secret()),
                ("owner_phase_secret", owner_phase_secret.expose_secret()),
                ("custodian_store_key", custodian_store_key().expose_secret()),
            ] {
                assert!(
                    !bytes.windows(secret.len()).any(|w| w == secret),
                    "secret {label} leaked in {}",
                    p.display()
                );
            }
        }
    }

    // Cold reopen + RecoverySession cold fetch -> decrypt file using ONLY RecoveryPhrase!
    let cust_reopened = ResourceSession::open(
        SqliteRepository::open(&cust_db).unwrap(),
        CUSTODIAN_STORE,
        custodian_store_key(),
        &mut entropy,
    )
    .unwrap();
    let prover_conn = AuthenticatedConnection::new(
        EndpointId::from_bytes([0xee; 32]),
        custodian_actor.genesis.device.endpoint,
        SessionRole::Initiator,
    );
    let verifier_conn = AuthenticatedConnection::new(
        custodian_actor.genesis.device.endpoint,
        EndpointId::from_bytes([0xee; 32]),
        SessionRole::Responder,
    );
    let rec_start = cust_reopened
        .kernel()
        .unwrap()
        .begin_recovery_session(&verifier_conn, PROFILE, owner.subject.user, &mut entropy)
        .unwrap();
    let rec_proof =
        prove_recovery_session(&prover_conn, PROFILE, rec_start.challenge(), &owner.root).unwrap();
    let rec_sess = cust_reopened
        .kernel()
        .unwrap()
        .finish_recovery_session(rec_start, &rec_proof)
        .unwrap();

    let RecoveryCustodyResponse::Inventory(inv) = cust_reopened
        .serve_recovery_custody_request(
            &rec_sess,
            &verifier_conn,
            &mut cust_objects,
            RecoveryCustodyRequest::Inventory,
        )
        .unwrap()
    else {
        panic!("expected Inventory");
    };
    assert_eq!(inv.len(), 1);
    let entry = &inv.as_slice()[0];
    let RecoveryCustodyResponse::Bundle(fetched_bundle) = cust_reopened
        .serve_recovery_custody_request(
            &rec_sess,
            &verifier_conn,
            &mut cust_objects,
            RecoveryCustodyRequest::Bundle {
                destination: entry.destination,
                backup: entry.backup,
            },
        )
        .unwrap()
    else {
        panic!("expected Bundle");
    };
    assert_eq!(*fetched_bundle, bundle);
    let opened = open_cold_custody_bundle(
        &owner.root,
        IDENTITY_PROFILE,
        PROFILE,
        owner.subject.user,
        entry,
        &fetched_bundle,
    )
    .unwrap();
    let direct = open_file_recovery_bundle_with_phrase(
        &owner.root,
        IDENTITY_PROFILE,
        &fetched_bundle.context,
        &fetched_bundle,
    )
    .unwrap();
    assert_eq!(direct.version(), opened.version());

    let mut rec_round =
        ColdCustodyBodyRound::new(entry.destination, entry.backup, &opened).unwrap();
    let mut recovered_objects = CountObjects::default();
    let verified_body = loop {
        match rec_round.next_step().unwrap() {
            ColdCustodyBodyStep::Request(req) => {
                let resp = cust_reopened
                    .serve_recovery_custody_request(
                        &rec_sess,
                        &verifier_conn,
                        &mut cust_objects,
                        req,
                    )
                    .unwrap();
                assert!(matches!(
                    rec_round
                        .supply_response(&mut recovered_objects, resp)
                        .unwrap(),
                    ColdCustodyBodyInput::Verified(_)
                ));
            }
            ColdCustodyBodyStep::Complete => break rec_round.finish().unwrap(),
        }
    };
    assert_eq!(verified_body.version(), opened.version());

    let mut reader = opened.open_full_reader().unwrap();
    let mut plaintext = Vec::new();
    loop {
        match reader.step(&recovered_objects).unwrap() {
            RecoveryBundleReadStep::Manifest => {}
            RecoveryBundleReadStep::Fragment(frag) => plaintext.extend_from_slice(frag.as_bytes()),
            RecoveryBundleReadStep::Complete => break,
        }
    }
    reader.finish().unwrap();
    assert_eq!(plaintext, SECRET_PLAINTEXT);
}
