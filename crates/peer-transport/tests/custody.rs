#![allow(
    clippy::large_futures,
    reason = "async integration tests combine multi-peer handshake and transfer futures inline"
)]
#![cfg(not(target_arch = "wasm32"))]

use std::future::poll_fn;
use std::sync::{Arc, Mutex};

use identity_root::RecoveryPhrase;
use peer_transport::{
    CustodyCheckProgress, CustodyIncoming, CustodyUploadProgress, DeviceConnection,
    ProtectionAction, ProtectionDriver, ProtectionOutcome, ProtectionTargets,
    RecoveryCustodyFetchProgress, RecoveryIncoming, RecoveryProverConnection,
    RecoveryVerifierConnection, ReplicaIncoming, TransportEndpoint,
};
use peer_workflows::{
    CustodyReceiptSigner, CustodyTaskKey, FileIntentService, FileProtectionPhase, FileWriteIntent,
    LocalCustodySpec, RecoveryBundleReadStep, RecoveryTargetSpec, ResourceSession,
    open_cold_custody_bundle,
};
use protocol_crypto::{
    CustodianSigner, CustodianSigningKey, LocalStoreKey, verify_custody_receipt_signature,
};
use protocol_types::recovery::{CustodyActor, CustodyDurability};
use protocol_types::replication::ReplicaCustodyScope;
use protocol_types::{BackupId, FileVersionId, LocalStoreId, OperationId, RecoveryTargetId};
use replica_kernel::repository::ObjectRepository;
use replica_kernel::{ControlTransition, FileReadRequest, Kernel};

#[path = "support/bodies.rs"]
mod bodies;
#[path = "support/resources.rs"]
mod resources;
mod support;
use bodies::*;
use resources::*;
use support::*;

const DESTINATION: RecoveryTargetId = RecoveryTargetId::from_bytes([0x61; 32]);
const BACKUP: BackupId = BackupId::from_bytes([0x71; 32]);
const OPERATION: OperationId = OperationId::from_bytes([0x72; 32]);
const CUSTODIAN_STORE: LocalStoreId = LocalStoreId::from_bytes([0x81; 32]);
const RESPONSE_BUDGET: usize = 256 * 1024;
const REQUEST_BUDGET: usize = 256 * 1024;

fn custodian_store_key() -> LocalStoreKey {
    LocalStoreKey::from_bytes([0x82; 32])
}

async fn accept_custody(link: &DeviceConnection) -> CustodyIncoming<'_> {
    match link.accept_replica().await.unwrap() {
        ReplicaIncoming::Custody(incoming) => incoming,
        _ => panic!("expected Custody replica stream"),
    }
}

async fn connect_authenticated(
    endpoints: [&TransportEndpoint; 2],
    actors: [&Actor; 2],
    owner_kernel: &Kernel,
    cust_session: &Mutex<Session>,
) -> (
    [DeviceConnection; 2],
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
) {
    let (out, incoming) = tokio::join!(
        endpoints[0].connect(endpoints[1].addr()),
        endpoints[1].accept()
    );
    let (conn0, watch0) = out.unwrap();
    let (conn1, watch1) = incoming.unwrap().unwrap();
    let w0 = tokio::spawn(watch0);
    let w1 = tokio::spawn(watch1);
    let starts = {
        let cust_guard = cust_session.lock().unwrap();
        let cust_kernel = cust_guard.kernel().unwrap();
        [
            conn0
                .begin_device_session(
                    owner_kernel,
                    &actors[0].caller(owner_kernel),
                    PROFILE,
                    actors[1].subject,
                    &mut Entropy(0x90),
                )
                .unwrap(),
            conn1
                .begin_device_session(
                    cust_kernel,
                    &actors[1].caller(cust_kernel),
                    PROFILE,
                    actors[0].subject,
                    &mut Entropy(0xa0),
                )
                .unwrap(),
        ]
    };
    let [h0, h1] = exchange_hellos(starts).await;
    let proofs = {
        let cust_guard = cust_session.lock().unwrap();
        let cust_kernel = cust_guard.kernel().unwrap();
        [
            h0.prove(owner_kernel, &actors[0].device).unwrap(),
            h1.prove(cust_kernel, &actors[1].device).unwrap(),
        ]
    };
    let peer_proofs = exchange_proofs(proofs).await;
    let [p0, p1] = peer_proofs;
    let d0 = p0.finish(owner_kernel).unwrap();
    let d1 = {
        let cust_guard = cust_session.lock().unwrap();
        p1.finish(cust_guard.kernel().unwrap()).unwrap()
    };
    ([d0, d1], w0, w1)
}

async fn connect_recovery(
    custodian_endpoint: &TransportEndpoint,
    cust_session: &Mutex<Session>,
    prover_endpoint: &TransportEndpoint,
    owner_user: protocol_types::UserId,
    phrase: &RecoveryPhrase,
) -> (
    RecoveryVerifierConnection,
    RecoveryProverConnection,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
) {
    let (out, incoming) = tokio::join!(
        prover_endpoint.connect_recovery(custodian_endpoint.addr()),
        custodian_endpoint.accept()
    );
    let (p_t, pw) = out.unwrap();
    let (v_t, vw) = incoming.unwrap().unwrap();
    let vw_h = tokio::spawn(vw);
    let pw_h = tokio::spawn(pw);
    let vh = {
        let cust_guard = cust_session.lock().unwrap();
        v_t.begin_recovery_session(
            cust_guard.kernel().unwrap(),
            PROFILE,
            owner_user,
            &mut Entropy(0x50),
        )
        .unwrap()
    };
    let ph = p_t.accept_recovery_session();
    let (v_peer, p_res) = tokio::join!(vh.exchange(), async {
        let challenge = ph.receive_challenge().await?;
        challenge.prove(PROFILE, phrase)?.send_proof().await
    });
    let v_conn = {
        let cust_guard = cust_session.lock().unwrap();
        v_peer
            .unwrap()
            .finish(cust_guard.kernel().unwrap())
            .unwrap()
    };
    (v_conn, p_res.unwrap(), vw_h, pw_h)
}

async fn serve_custody_loop(
    server_link: &DeviceConnection,
    session: Arc<Mutex<Session>>,
    objects: Arc<Mutex<Objects>>,
    custodian_key: Arc<CustodianSigningKey>,
) {
    let incoming = accept_custody(server_link).await;
    let mut server = {
        let guard = session.lock().unwrap();
        incoming.qualify(&guard, REQUEST_BUDGET).unwrap()
    };
    let mut entropy = Entropy(0xb1);
    while let Some(request) = server.receive().await.unwrap() {
        let mut reply = {
            let mut s = session.lock().unwrap();
            let mut o = objects.lock().unwrap();
            request
                .prepare_reply(
                    &mut s,
                    &mut *o,
                    CustodyReceiptSigner::custodian(custodian_key.as_ref()),
                    &mut entropy,
                )
                .unwrap()
        };
        server = poll_fn(|cx| {
            let guard = session.lock().unwrap();
            reply.poll_send(&guard, cx)
        })
        .await
        .unwrap();
    }
}

async fn run_upload_over_quic(
    owner_link: &DeviceConnection,
    owner_session: &mut Session,
    owner_actor: &Actor,
    owner_objects: &mut Objects,
    scope: ReplicaCustodyScope,
    target_ref: protocol_types::ResourceRef,
    version: FileVersionId,
) -> protocol_types::recovery::SignedCustodyReceiptV1 {
    let mut entropy = Entropy(0xc1);
    let client = owner_link
        .begin_custody(owner_session.kernel().unwrap(), scope, RESPONSE_BUDGET)
        .unwrap()
        .open()
        .await
        .unwrap();
    let owner_caller = owner_actor.caller(owner_session.kernel().unwrap());
    let mut upload = client
        .begin_upload(owner_session, &owner_caller, target_ref, version)
        .unwrap();
    loop {
        let progress = {
            let caller = owner_actor.caller(owner_session.kernel().unwrap());
            upload
                .advance(owner_session, &caller, owner_objects, &mut entropy)
                .unwrap()
        };
        match progress {
            CustodyUploadProgress::NeedsNetwork => {
                upload = upload.exchange().await.unwrap();
            }
            CustodyUploadProgress::NeedBodyObject(_) => continue,
            CustodyUploadProgress::ReceiptRecorded(_) => continue,
            CustodyUploadProgress::Complete => break,
            CustodyUploadProgress::Unavailable => panic!("custody upload unexpectedly unavailable"),
        }
    }
    let (client, receipt) = upload.finish().unwrap();
    client.finish().unwrap();
    receipt.expect("expected persisted receipt")
}

async fn run_check_over_quic(
    owner_link: &DeviceConnection,
    owner_session: &mut Session,
    owner_actor: &Actor,
    scope: ReplicaCustodyScope,
    fact_id: protocol_types::FactId,
    key: &protocol_crypto::DomainIndexKey,
) -> FileProtectionPhase {
    let mut entropy = Entropy(0xd1);
    let client = owner_link
        .begin_custody(owner_session.kernel().unwrap(), scope, RESPONSE_BUDGET)
        .unwrap()
        .open()
        .await
        .unwrap();
    let owner_caller = owner_actor.caller(owner_session.kernel().unwrap());
    let check = owner_session
        .begin_custody_replica_check(
            &owner_caller,
            scope.destination,
            FileReadRequest {
                target: target(),
                version: fact_id,
                proofs: &[],
            },
            key,
        )
        .unwrap();
    let mut fetch = client
        .begin_replica_check(owner_session, &owner_caller, check)
        .unwrap();
    let status = loop {
        let progress = {
            let caller = owner_actor.caller(owner_session.kernel().unwrap());
            fetch.advance(owner_session, &caller, &mut entropy).unwrap()
        };
        match progress {
            CustodyCheckProgress::NeedsNetwork => {
                fetch = fetch.exchange().await.unwrap();
            }
            CustodyCheckProgress::BundleVerified | CustodyCheckProgress::ObjectVerified(_) => {
                continue;
            }
            CustodyCheckProgress::Verified(status) | CustodyCheckProgress::Failed(status) => {
                break status;
            }
        }
    };
    fetch.into_client().unwrap().finish().unwrap();
    status.phase
}

fn setup_actors_slice(actors: &[&Actor]) -> (Session, protocol_crypto::ManagementSigningKey) {
    let [owner, other] = [actors[0], actors[1]];
    let mut session = ResourceSession::create(
        TestRepository::default(),
        STORE,
        store_key(),
        &mut Entropy(0xf0),
    )
    .unwrap();
    for actor in [owner, other] {
        session
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(actor.genesis.clone()),
                    expected_user: actor.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut Entropy(0xf1),
            )
            .unwrap();
    }
    let kernel = session.kernel().unwrap();
    let manager = protocol_crypto::ManagementSigningKey::generate(
        protocol_types::control::ControlScope::Domain(DOMAIN),
        &mut Entropy(0xe0),
    )
    .unwrap();
    let genesis = replica_kernel::authority::DomainGenesis::sign(
        DOMAIN,
        reference(kernel, owner),
        replica_kernel::Appointment::new(0, owner.subject, &manager).unwrap(),
        reference(kernel, owner),
        index().commitment(),
        protocol_types::IntentNonce::from_bytes([0; 32]),
        &owner.device,
    )
    .unwrap();
    session
        .apply_control(
            ControlTransition::CreateDomain(Box::new(genesis)),
            &mut Entropy(0xf2),
        )
        .unwrap();
    rotate(&mut session, owner, &manager, vec![], 0x61);
    (session, manager)
}

#[tokio::test]
async fn quic_custody_upload_live_check_and_cold_disaster_recovery_from_phrase_alone() {
    deadline(async {
        const PAYLOAD: &[u8] = b"end-to-end-quic-custody-payload-surviving-total-device-loss";

        let owner_ep = TransportEndpoint::bind(builder()).await.unwrap();
        let cust_ep = TransportEndpoint::bind(builder()).await.unwrap();
        let owner = Actor::new(10, owner_ep.id());
        let saved_words = owner.root.expose_words().as_str().to_owned();
        let owner_user = owner.subject.user;
        let custodian_actor = Actor::new(30, cust_ep.id());
        let mut entropy = Entropy(0x41);
        let custodian_key = Arc::new(CustodianSigningKey::generate(&mut entropy).unwrap());
        let custodian_id = custodian_key.custodian_id();

        let (mut owner_session, _) = setup_actors_slice(&[&owner, &custodian_actor]);
        let mut owner_objects = Objects::default();
        let body = Body::new(&[PAYLOAD]);
        body.cache(&mut owner_session, &mut owner_objects);
        let key = index();
        let owner_caller = owner.caller(owner_session.kernel().unwrap());
        owner_session
            .cache_current_domain_index_key(&owner_caller, DOMAIN, &owner.receiving, &mut entropy)
            .unwrap();

        let mut svc = FileIntentService::new();
        svc.submit(
            &mut owner_session,
            &owner_caller,
            OPERATION,
            FileWriteIntent::Create {
                target: target(),
                profile: PROFILE,
                write_policy: protocol_types::ResourceWritePolicy::DomainEditors,
                content: body.content.clone(),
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

        // Non-member custodian setup: only UserControl identities.
        let mut cust_session_val = ResourceSession::create(
            TestRepository::default(),
            CUSTODIAN_STORE,
            custodian_store_key(),
            &mut entropy,
        )
        .unwrap();
        for actor in [&custodian_actor, &owner] {
            cust_session_val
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
        let cust_caller = custodian_actor.caller(cust_session_val.kernel().unwrap());
        cust_session_val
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
        assert!(
            cust_session_val
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .is_err()
        );
        let cust_objects_val = Objects {
            namespace: CUSTODIAN_STORE,
            ..Default::default()
        };

        let cust_session = Arc::new(Mutex::new(cust_session_val));
        let cust_objects = Arc::new(Mutex::new(cust_objects_val));

        let scope = ReplicaCustodyScope {
            destination: DESTINATION,
            backup: BACKUP,
        };
        {
            let ([owner_link, cust_link], w0, w1) = connect_authenticated(
                [&owner_ep, &cust_ep],
                [&owner, &custodian_actor],
                owner_session.kernel().unwrap(),
                &cust_session,
            )
            .await;

            let server_task = tokio::spawn({
                let cust_session = cust_session.clone();
                let cust_objects = cust_objects.clone();
                let custodian_key = Arc::clone(&custodian_key);
                async move {
                    serve_custody_loop(
                        &cust_link,
                        cust_session.clone(),
                        cust_objects.clone(),
                        Arc::clone(&custodian_key),
                    )
                    .await;
                    serve_custody_loop(&cust_link, cust_session, cust_objects, custodian_key).await;
                }
            });

            let receipt = run_upload_over_quic(
                &owner_link,
                &mut owner_session,
                &owner,
                &mut owner_objects,
                scope,
                target(),
                version,
            )
            .await;
            verify_custody_receipt_signature(&receipt).unwrap();

            let phase = run_check_over_quic(
                &owner_link,
                &mut owner_session,
                &owner,
                scope,
                fact_id,
                &key,
            )
            .await;
            assert_eq!(phase, FileProtectionPhase::ExtraReplicaVerified);

            server_task.await.unwrap();
            drop(owner_link);
            w0.abort();
            w1.abort();
        }

        // Completely destroy owner device A, its session, keys, objects, and endpoint!
        drop(owner_session);
        drop(owner_objects);
        drop(owner);
        drop(owner_ep);

        // Brand-new recovery device C with ONLY the 24-word RecoveryPhrase!
        let restored_phrase = RecoveryPhrase::import(&saved_words, "").unwrap();
        let device_c_ep = TransportEndpoint::bind(builder()).await.unwrap();
        let (v_conn, p_conn, vw, pw) = connect_recovery(
            &cust_ep,
            &cust_session,
            &device_c_ep,
            owner_user,
            &restored_phrase,
        )
        .await;

        let server_rec = tokio::spawn({
            let cust_session = cust_session.clone();
            let cust_objects = cust_objects.clone();
            async move {
                let incoming = match v_conn.accept_recovery().await.unwrap() {
                    RecoveryIncoming::Custody(incoming) => incoming,
                    _ => panic!("expected RecoveryIncoming::Custody"),
                };
                let mut server = {
                    let s = cust_session.lock().unwrap();
                    incoming.qualify(&s).unwrap()
                };
                while let Some(query) = server.receive().await.unwrap() {
                    let mut reply = {
                        let s = cust_session.lock().unwrap();
                        let mut o = cust_objects.lock().unwrap();
                        query.prepare_reply(&s, &mut *o).unwrap()
                    };
                    server = poll_fn(|cx| {
                        let s = cust_session.lock().unwrap();
                        reply.poll_send(&s, cx)
                    })
                    .await
                    .unwrap();
                }
            }
        });

        let rec_client = p_conn
            .begin_custody(RESPONSE_BUDGET)
            .unwrap()
            .open()
            .await
            .unwrap();
        let (rec_client, inventory) = rec_client.fetch_inventory().await.unwrap();
        assert_eq!(inventory.len(), 1);
        let entry = inventory.as_slice()[0];
        assert_eq!(entry.destination, DESTINATION);
        assert_eq!(entry.backup, BACKUP);
        assert_eq!(entry.version, version);

        let (rec_client, maybe_bundle) = rec_client
            .fetch_bundle(entry.destination, entry.backup)
            .await
            .unwrap();
        let fetched_bundle = maybe_bundle.expect("bundle missing from custodian");
        let opened = open_cold_custody_bundle(
            &restored_phrase,
            IDENTITY_PROFILE,
            PROFILE,
            owner_user,
            &entry,
            &fetched_bundle,
        )
        .unwrap();

        let mut recovered_objects = Objects::default();
        let mut fetch = rec_client
            .begin_body_fetch(entry.destination, entry.backup, &opened)
            .unwrap();
        loop {
            match fetch.advance(&mut recovered_objects).unwrap() {
                RecoveryCustodyFetchProgress::NeedsNetwork(_) => {
                    fetch = fetch.exchange().await.unwrap();
                }
                RecoveryCustodyFetchProgress::VerifiedObject(_) => continue,
                RecoveryCustodyFetchProgress::Unavailable(id) => {
                    panic!("unexpected missing recovery object {id:?}")
                }
                RecoveryCustodyFetchProgress::Complete => break,
            }
        }
        let (rec_client, verified_body) = fetch.finish().unwrap();
        assert_eq!(verified_body.version(), opened.version());
        rec_client.finish().unwrap();
        server_rec.await.unwrap();
        drop(p_conn);
        vw.abort();
        pw.abort();

        let mut reader = opened.open_full_reader().unwrap();
        let mut plaintext = Vec::new();
        loop {
            match reader.step(&recovered_objects).unwrap() {
                RecoveryBundleReadStep::Manifest => {}
                RecoveryBundleReadStep::Fragment(frag) => {
                    plaintext.extend_from_slice(frag.as_bytes());
                }
                RecoveryBundleReadStep::Complete => break,
            }
        }
        reader.finish().unwrap();
        assert_eq!(plaintext, PAYLOAD);
    })
    .await;
}

#[tokio::test]
async fn quic_physical_loss_degrades_owner_status_and_revoked_custody_serves_only_cold_recovery() {
    deadline(async {
        const PAYLOAD: &[u8] = b"custody-loss-and-revocation-integration-payload";

        let owner_ep = TransportEndpoint::bind(builder()).await.unwrap();
        let cust_ep = TransportEndpoint::bind(builder()).await.unwrap();
        let owner = Actor::new(14, owner_ep.id());
        let custodian_actor = Actor::new(34, cust_ep.id());
        let mut entropy = Entropy(0x45);
        let custodian_key = Arc::new(CustodianSigningKey::generate(&mut entropy).unwrap());
        let custodian_id = custodian_key.custodian_id();

        let (mut owner_session, _) = setup_actors_slice(&[&owner, &custodian_actor]);
        let mut owner_objects = Objects::default();
        let body = Body::new(&[PAYLOAD]);
        let chunk_id = body.ordered[1].id();
        body.cache(&mut owner_session, &mut owner_objects);
        let key = index();
        let owner_caller = owner.caller(owner_session.kernel().unwrap());
        owner_session
            .cache_current_domain_index_key(&owner_caller, DOMAIN, &owner.receiving, &mut entropy)
            .unwrap();

        let mut svc = FileIntentService::new();
        svc.submit(
            &mut owner_session,
            &owner_caller,
            OPERATION,
            FileWriteIntent::Create {
                target: target(),
                profile: PROFILE,
                write_policy: protocol_types::ResourceWritePolicy::DomainEditors,
                content: body.content.clone(),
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

        let mut cust_session_val = ResourceSession::create(
            TestRepository::default(),
            CUSTODIAN_STORE,
            custodian_store_key(),
            &mut entropy,
        )
        .unwrap();
        for actor in [&custodian_actor, &owner] {
            cust_session_val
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
        let cust_caller = custodian_actor.caller(cust_session_val.kernel().unwrap());
        cust_session_val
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
        let cust_objects_val = Objects {
            namespace: CUSTODIAN_STORE,
            ..Default::default()
        };

        let cust_session = Arc::new(Mutex::new(cust_session_val));
        let cust_objects = Arc::new(Mutex::new(cust_objects_val));
        let scope = ReplicaCustodyScope {
            destination: DESTINATION,
            backup: BACKUP,
        };

        let ([owner_link, cust_link], w0, w1) = connect_authenticated(
            [&owner_ep, &cust_ep],
            [&owner, &custodian_actor],
            owner_session.kernel().unwrap(),
            &cust_session,
        )
        .await;

        let server_task = tokio::spawn({
            let cust_session = cust_session.clone();
            let cust_objects = cust_objects.clone();
            let custodian_key = Arc::clone(&custodian_key);
            async move {
                // 5 streams total: upload, check1 (verified), check2 (missing chunk -> NeedsAttention),
                // repair upload, check3 (verified again), plus 6th stream after revocation -> Unavailable.
                for _ in 0..6 {
                    serve_custody_loop(
                        &cust_link,
                        cust_session.clone(),
                        cust_objects.clone(),
                        Arc::clone(&custodian_key),
                    )
                    .await;
                }
                cust_link
            }
        });

        run_upload_over_quic(
            &owner_link,
            &mut owner_session,
            &owner,
            &mut owner_objects,
            scope,
            target(),
            version,
        )
        .await;
        assert_eq!(
            run_check_over_quic(
                &owner_link,
                &mut owner_session,
                &owner,
                scope,
                fact_id,
                &key
            )
            .await,
            FileProtectionPhase::ExtraReplicaVerified
        );

        // Stream 3: Simulate physical object deletion on custodian -> live check degrades to NeedsAttention!
        cust_objects.lock().unwrap().remove(chunk_id).unwrap();
        assert_eq!(
            run_check_over_quic(
                &owner_link,
                &mut owner_session,
                &owner,
                scope,
                fact_id,
                &key
            )
            .await,
            FileProtectionPhase::NeedsAttention
        );

        // Stream 4 & 5: Re-upload repairs missing chunk and live check restores ExtraReplicaVerified.
        run_upload_over_quic(
            &owner_link,
            &mut owner_session,
            &owner,
            &mut owner_objects,
            scope,
            target(),
            version,
        )
        .await;
        assert_eq!(
            run_check_over_quic(
                &owner_link,
                &mut owner_session,
                &owner,
                scope,
                fact_id,
                &key
            )
            .await,
            FileProtectionPhase::ExtraReplicaVerified
        );

        // Revoke local custody service on custodian: live replica check (stream 6) now sees Unavailable -> NeedsAttention!
        {
            let mut s = cust_session.lock().unwrap();
            let caller = custodian_actor.caller(s.kernel().unwrap());
            s.revoke_local_custody(&caller, DESTINATION, &mut entropy)
                .unwrap();
        }
        assert_eq!(
            run_check_over_quic(
                &owner_link,
                &mut owner_session,
                &owner,
                scope,
                fact_id,
                &key
            )
            .await,
            FileProtectionPhase::NeedsAttention
        );

        let _cust_link = server_task.await.unwrap();
        drop(owner_link);
        w0.abort();
        w1.abort();

        // Even after revocation, accepted backups remain served over root-authenticated RecoverySession!
        let rec_ep = TransportEndpoint::bind(builder()).await.unwrap();
        let (v_conn, p_conn, vw, pw) = connect_recovery(
            &cust_ep,
            &cust_session,
            &rec_ep,
            owner.subject.user,
            &owner.root,
        )
        .await;
        let server_rec = tokio::spawn({
            let cust_session = cust_session.clone();
            let cust_objects = cust_objects.clone();
            async move {
                let RecoveryIncoming::Custody(incoming) = v_conn.accept_recovery().await.unwrap()
                else {
                    panic!("expected RecoveryIncoming::Custody");
                };
                let mut server = {
                    let s = cust_session.lock().unwrap();
                    incoming.qualify(&s).unwrap()
                };
                while let Some(query) = server.receive().await.unwrap() {
                    let mut reply = {
                        let s = cust_session.lock().unwrap();
                        let mut o = cust_objects.lock().unwrap();
                        query.prepare_reply(&s, &mut *o).unwrap()
                    };
                    server = poll_fn(|cx| {
                        let s = cust_session.lock().unwrap();
                        reply.poll_send(&s, cx)
                    })
                    .await
                    .unwrap();
                }
            }
        });
        let rec_client = p_conn
            .begin_custody(RESPONSE_BUDGET)
            .unwrap()
            .open()
            .await
            .unwrap();
        let (rec_client, inventory) = rec_client.fetch_inventory().await.unwrap();
        assert_eq!(inventory.len(), 1);
        let (rec_client, bundle) = rec_client.fetch_bundle(DESTINATION, BACKUP).await.unwrap();
        assert!(bundle.is_some());
        rec_client.finish().unwrap();
        server_rec.await.unwrap();
        drop(p_conn);
        vw.abort();
        pw.abort();
    })
    .await;
}

async fn drive_custody_server_until_close(
    link: Arc<DeviceConnection>,
    session: Arc<Mutex<Session>>,
    objects: Arc<Mutex<Objects>>,
    custodian_key: Option<Arc<CustodianSigningKey>>,
) {
    let mut entropy = Entropy(0xb5);
    loop {
        let Ok(incoming) = link.accept_replica().await else {
            break;
        };
        let ReplicaIncoming::Custody(incoming) = incoming else {
            panic!("expected Custody replica stream");
        };
        let mut server = {
            let guard = session.lock().unwrap();
            incoming.qualify(&guard, REQUEST_BUDGET).unwrap()
        };
        while let Ok(Some(request)) = server.receive().await {
            let mut reply = {
                let mut s = session.lock().unwrap();
                let mut o = objects.lock().unwrap();
                let signer = match custodian_key.as_ref() {
                    Some(key) => CustodyReceiptSigner::custodian(key.as_ref()),
                    None => CustodyReceiptSigner::StoredLocalDevice,
                };
                request
                    .prepare_reply(&mut s, &mut *o, signer, &mut entropy)
                    .unwrap()
            };
            server = match poll_fn(|cx| {
                let guard = session.lock().unwrap();
                reply.poll_send(&guard, cx)
            })
            .await
            {
                Ok(next) => next,
                Err(_) => return,
            };
        }
    }
}

fn prepare_file_for_custody(
    owner_session: &mut Session,
    owner_objects: &mut Objects,
    owner: &Actor,
    target_ref: protocol_types::ResourceRef,
    key: &protocol_crypto::DomainIndexKey,
    chunks: &[&[u8]],
    op: OperationId,
) -> (
    protocol_types::FactId,
    FileVersionId,
    peer_workflows::ValidatedFileRecoveryClosure,
) {
    let mut entropy = Entropy(0x41);
    let body = Body::new(chunks);
    body.cache(owner_session, owner_objects);
    let owner_caller = owner.caller(owner_session.kernel().unwrap());
    owner_session
        .cache_current_domain_index_key(&owner_caller, DOMAIN, &owner.receiving, &mut entropy)
        .unwrap();
    let mut svc = FileIntentService::new();
    svc.submit(
        owner_session,
        &owner_caller,
        op,
        FileWriteIntent::Create {
            target: target_ref,
            profile: PROFILE,
            write_policy: protocol_types::ResourceWritePolicy::DomainEditors,
            content: body.content.clone(),
        },
        &mut entropy,
    )
    .unwrap();
    svc.prepare(owner_session, &owner_caller, op, &mut entropy)
        .unwrap();
    let prepared = svc
        .prepare_admission(
            owner_session,
            &owner_caller,
            op,
            &owner.device,
            &mut entropy,
        )
        .unwrap();
    let fact_id = prepared.fact().id();
    let version = FileVersionId::from_fact_id(fact_id);
    let mut validation = svc
        .begin_file_commit(
            owner_session,
            owner_objects,
            &owner_caller,
            op,
            prepared,
            key,
        )
        .unwrap();
    while svc
        .advance_file_commit(owner_session, owner_objects, &owner_caller, &mut validation)
        .unwrap()
        .is_some()
    {}
    svc.commit_validated_file(
        owner_session,
        owner_objects,
        &owner_caller,
        validation,
        &mut entropy,
    )
    .unwrap();
    let mut body_check = owner_session
        .open_file_body_check(
            owner_objects,
            &owner_caller,
            FileReadRequest {
                target: target_ref,
                version: fact_id,
                proofs: &[],
            },
            key,
        )
        .unwrap();
    while owner_session
        .check_file_body(owner_objects, &owner_caller, &mut body_check)
        .unwrap()
        .is_some()
    {}
    let closure = owner_session
        .finish_file_recovery_closure_check(owner_objects, &owner_caller, body_check)
        .unwrap();
    (fact_id, version, closure)
}

fn sign_user_device_record(
    owner: &Actor,
    predecessor: protocol_types::UserControlId,
    changes: replica_kernel::identity::DeviceChanges,
    nonce: u8,
) -> replica_kernel::ControlRecord<replica_kernel::identity::DeviceChanges> {
    use protocol_types::{IntentNonce, control::ControlScope};
    use replica_kernel::{ControlRecord, DeviceRef, Request, SignedRequest};

    let reference = DeviceRef {
        subject: owner.subject,
        control: predecessor,
    };
    ControlRecord::sign(
        SignedRequest::sign(
            Request {
                scope: ControlScope::User(owner.subject.user),
                predecessor,
                term: 0,
                requester: reference,
                nonce: IntentNonce::from_bytes([nonce; 32]),
                action: changes,
            },
            &owner.device,
        )
        .unwrap(),
        reference,
        &owner.manager,
    )
    .unwrap()
}

fn make_peer_device(
    owner: &Actor,
    peer_ep: protocol_types::EndpointId,
    seed: u8,
) -> (
    Actor,
    replica_kernel::ControlRecord<replica_kernel::identity::DeviceChanges>,
) {
    use protocol_crypto::{DeviceSigningKey, HpkeReceivingKey, ManagementSigningKey};
    use protocol_types::control::ControlScope;
    use replica_kernel::identity::{DeviceChanges, DeviceRegistration};

    let mut entropy = Entropy(seed);
    let device = DeviceSigningKey::generate(&mut entropy).unwrap();
    let receiving = HpkeReceivingKey::generate(&mut entropy).unwrap();
    let manager =
        ManagementSigningKey::generate(ControlScope::User(owner.subject.user), &mut entropy)
            .unwrap();
    let reg =
        DeviceRegistration::sign(owner.subject.user, peer_ep, receiving.public_key(), &device)
            .unwrap();
    let record = sign_user_device_record(
        owner,
        owner.genesis.id(),
        DeviceChanges {
            enroll: vec![reg.clone()],
            retire: protocol_types::CanonicalSet::new(vec![]),
            next_manager: None,
        },
        seed,
    );
    let peer_actor = Actor {
        subject: reg.subject,
        root: identity_root::RecoveryPhrase::generate(&mut Entropy(seed.wrapping_add(1))).unwrap(),
        device,
        genesis: owner.genesis.clone(),
        manager,
        receiving,
    };
    (peer_actor, record)
}

fn setup_actors_with_control(
    actors: &[&Actor],
    extra_user_record: Option<
        &replica_kernel::ControlRecord<replica_kernel::identity::DeviceChanges>,
    >,
) -> (Session, protocol_crypto::ManagementSigningKey) {
    let [owner, other] = [actors[0], actors[1]];
    let mut session = ResourceSession::create(
        TestRepository::default(),
        STORE,
        store_key(),
        &mut Entropy(0xf0),
    )
    .unwrap();
    for actor in [owner, other] {
        session
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(actor.genesis.clone()),
                    expected_user: actor.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut Entropy(0xf1),
            )
            .unwrap();
    }
    if let Some(record) = extra_user_record {
        session
            .apply_control(
                ControlTransition::ObserveUser(Box::new(record.clone())),
                &mut Entropy(0xf4),
            )
            .unwrap();
    }
    let kernel = session.kernel().unwrap();
    let manager = protocol_crypto::ManagementSigningKey::generate(
        protocol_types::control::ControlScope::Domain(DOMAIN),
        &mut Entropy(0xe0),
    )
    .unwrap();
    let genesis = replica_kernel::authority::DomainGenesis::sign(
        DOMAIN,
        reference(kernel, owner),
        replica_kernel::Appointment::new(0, owner.subject, &manager).unwrap(),
        reference(kernel, owner),
        index().commitment(),
        protocol_types::IntentNonce::from_bytes([0; 32]),
        &owner.device,
    )
    .unwrap();
    session
        .apply_control(
            ControlTransition::CreateDomain(Box::new(genesis)),
            &mut Entropy(0xf2),
        )
        .unwrap();
    rotate(&mut session, owner, &manager, vec![], 0x61);
    (session, manager)
}

#[tokio::test]
async fn protection_driver_concurrent_multi_target_and_live_wakeup() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let owner_ep = TransportEndpoint::bind(builder()).await.unwrap();
        let peer_ep = TransportEndpoint::bind(builder()).await.unwrap();
        let cust_ep = TransportEndpoint::bind(builder()).await.unwrap();

        let owner = Actor::new(21, owner_ep.id());
        let (peer, enroll_peer) = make_peer_device(&owner, peer_ep.id(), 120);
        let peer = Arc::new(peer);
        let custodian_actor = Actor::new(23, cust_ep.id());

        let (mut owner_session, _) =
            setup_actors_with_control(&[&owner, &custodian_actor], Some(&enroll_peer));

        let mut owner_objects = Objects::default();
        let key = index();
        let (fact_1, ver_1, closure_1) = prepare_file_for_custody(
            &mut owner_session,
            &mut owner_objects,
            &owner,
            target(),
            &key,
            &[b"multi-target-v1-", b"payload-part"],
            OPERATION,
        );
        let mut entropy = Entropy(0x70);
        let custodian_key = Arc::new(CustodianSigningKey::generate(&mut entropy).unwrap());
        let target_cust: RecoveryTargetId = DESTINATION;
        let target_peer = RecoveryTargetId::from_bytes([0x62; 32]);

        {
            let owner_caller = owner.caller(owner_session.kernel().unwrap());
            owner_session
                .approve_recovery_target(
                    &owner_caller,
                    target_cust,
                    RecoveryTargetSpec {
                        actor: CustodyActor::Custodian(custodian_key.custodian_id()),
                        durability: CustodyDurability::IndependentDurable,
                    },
                    &mut entropy,
                )
                .unwrap();
            owner_session
                .approve_recovery_target(
                    &owner_caller,
                    target_peer,
                    RecoveryTargetSpec {
                        actor: CustodyActor::PeerDevice(peer.subject),
                        durability: CustodyDurability::IndependentDurable,
                    },
                    &mut entropy,
                )
                .unwrap();
            owner_session
                .prepare_file_protection(&owner_caller, BACKUP, &closure_1, &mut entropy)
                .unwrap();
        }

        // Initialize custodian session & peer session cleanly.
        let mut cust_session_val = ResourceSession::create(
            TestRepository::default(),
            CUSTODIAN_STORE,
            custodian_store_key(),
            &mut entropy,
        )
        .unwrap();
        for actor in [&custodian_actor, &owner] {
            cust_session_val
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
        {
            let cust_caller = custodian_actor.caller(cust_session_val.kernel().unwrap());
            cust_session_val
                .approve_local_custody(
                    &cust_caller,
                    target_cust,
                    LocalCustodySpec {
                        owner: owner.subject.user,
                        actor: CustodyActor::Custodian(custodian_key.custodian_id()),
                        durability: CustodyDurability::IndependentDurable,
                    },
                    &mut entropy,
                )
                .unwrap();
        }
        let cust_session = Arc::new(Mutex::new(cust_session_val));
        let cust_objects = Arc::new(Mutex::new(Objects {
            namespace: CUSTODIAN_STORE,
            ..Default::default()
        }));

        let peer_store = LocalStoreId::from_bytes([0x83; 32]);
        let mut peer_session_val = ResourceSession::create(
            TestRepository::default(),
            peer_store,
            LocalStoreKey::from_bytes([0x84; 32]),
            &mut entropy,
        )
        .unwrap();
        peer_session_val
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(owner.genesis.clone()),
                    expected_user: owner.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut entropy,
            )
            .unwrap();
        peer_session_val
            .apply_control(
                ControlTransition::ObserveUser(Box::new(enroll_peer)),
                &mut entropy,
            )
            .unwrap();
        {
            let peer_caller = peer.caller(peer_session_val.kernel().unwrap());
            peer_session_val
                .approve_local_custody(
                    &peer_caller,
                    target_peer,
                    LocalCustodySpec {
                        owner: owner.subject.user,
                        actor: CustodyActor::PeerDevice(peer.subject),
                        durability: CustodyDurability::IndependentDurable,
                    },
                    &mut entropy,
                )
                .unwrap();
        }
        let peer_session = Arc::new(Mutex::new(peer_session_val));
        let peer_objects = Arc::new(Mutex::new(Objects {
            namespace: peer_store,
            ..Default::default()
        }));

        let ([owner_to_cust, cust_link], wc0, wc1) = connect_authenticated(
            [&owner_ep, &cust_ep],
            [&owner, &custodian_actor],
            owner_session.kernel().unwrap(),
            &cust_session,
        )
        .await;
        let ([owner_to_peer, peer_link], wp0, wp1) = connect_authenticated(
            [&owner_ep, &peer_ep],
            [&owner, peer.as_ref()],
            owner_session.kernel().unwrap(),
            &peer_session,
        )
        .await;

        let cust_srv = tokio::spawn(drive_custody_server_until_close(
            Arc::new(cust_link),
            cust_session.clone(),
            cust_objects.clone(),
            Some(Arc::clone(&custodian_key)),
        ));
        let peer_srv = tokio::spawn(drive_peer_custody_server_until_close(
            Arc::new(peer_link),
            peer_session.clone(),
            peer_objects.clone(),
            Arc::clone(&peer),
        ));

        let owner_caller = owner.caller(owner_session.kernel().unwrap());
        let mut driver = ProtectionDriver::new(
            &owner_session,
            &owner_caller,
            &key,
            ProtectionTargets::new(),
            RESPONSE_BUDGET,
        )
        .unwrap();

        // Exhaust initial empty-target finite scan, then register both targets dynamically.
        loop {
            match tokio::time::timeout(std::time::Duration::from_millis(50), driver.next()).await {
                Ok(action @ (ProtectionAction::Scan | ProtectionAction::Changed)) => {
                    assert!(
                        driver
                            .advance(
                                action,
                                &mut owner_session,
                                &mut owner_objects,
                                &[],
                                &mut entropy
                            )
                            .unwrap()
                            .is_none()
                    );
                }
                Ok(ProtectionAction::Ready(_)) => {
                    panic!("unexpected ready before targets inserted")
                }
                Err(_) => break,
            }
        }

        let cust_conn = Arc::new(owner_to_cust);
        let peer_conn = Arc::new(owner_to_peer);
        assert!(
            driver
                .insert_target(
                    owner_session.kernel().unwrap(),
                    target_cust,
                    Arc::clone(&cust_conn),
                )
                .unwrap()
        );
        assert!(
            driver
                .insert_target(
                    owner_session.kernel().unwrap(),
                    target_peer,
                    Arc::clone(&peer_conn),
                )
                .unwrap()
        );

        let mut verified = std::collections::BTreeSet::new();
        while verified.len() < 2 {
            let action = driver.next().await;
            if let Some(dispatch) = driver
                .advance(
                    action,
                    &mut owner_session,
                    &mut owner_objects,
                    &[],
                    &mut entropy,
                )
                .unwrap()
            {
                let key = dispatch.key;
                match dispatch.into_outcome() {
                    ProtectionOutcome::Progressed(_) => {}
                    ProtectionOutcome::Verified { status, .. } => {
                        assert_eq!(status.phase, FileProtectionPhase::ExtraReplicaVerified);
                        verified.insert(key);
                    }
                    other => panic!(
                        "unexpected outcome during multi-target protection: {}",
                        match other {
                            ProtectionOutcome::CheckFailed { .. } => "CheckFailed",
                            ProtectionOutcome::Unavailable { .. } => "Unavailable",
                            ProtectionOutcome::Failed { .. } => "Failed",
                            _ => "Other",
                        }
                    ),
                }
            }
        }
        assert!(verified.contains(&CustodyTaskKey {
            target: target(),
            version: ver_1,
            destination: target_cust,
        }));
        assert!(verified.contains(&CustodyTaskKey {
            target: target(),
            version: ver_1,
            destination: target_peer,
        }));

        // Prepare a second file version while driver is running: Changed wakes it autonomously!
        let target_2 = protocol_types::ResourceRef {
            domain: DOMAIN,
            resource: protocol_types::ResourceId::from_bytes([0x99; 32]),
        };
        let (fact_2, ver_2, closure_2) = prepare_file_for_custody(
            &mut owner_session,
            &mut owner_objects,
            &owner,
            target_2,
            &key,
            &[b"multi-target-v2"],
            OperationId::from_bytes([0x73; 32]),
        );
        let backup_2 = BackupId::from_bytes([0x74; 32]);
        owner_session
            .prepare_file_protection(&owner_caller, backup_2, &closure_2, &mut entropy)
            .unwrap();
        assert_ne!(fact_1, fact_2);

        let mut verified_v2 = std::collections::BTreeSet::new();
        while verified_v2.len() < 2 {
            let action = driver.next().await;
            if let Some(dispatch) = driver
                .advance(
                    action,
                    &mut owner_session,
                    &mut owner_objects,
                    &[],
                    &mut entropy,
                )
                .unwrap()
            {
                let key = dispatch.key;
                if let ProtectionOutcome::Verified { status, .. } = dispatch.into_outcome() {
                    assert_eq!(status.phase, FileProtectionPhase::ExtraReplicaVerified);
                    verified_v2.insert(key);
                }
            }
        }
        assert_eq!(verified_v2.iter().filter(|k| k.version == ver_2).count(), 2);
        assert!(
            owner_session
                .pending_custody_tasks(&owner_caller)
                .unwrap()
                .is_empty()
        );

        drop(driver);
        drop(cust_conn);
        drop(peer_conn);
        cust_srv.await.unwrap();
        peer_srv.await.unwrap();
        wc0.abort();
        wc1.abort();
        wp0.abort();
        wp1.abort();
    })
    .await
    .unwrap();
}

async fn drive_peer_custody_server_until_close(
    link: Arc<DeviceConnection>,
    session: Arc<Mutex<Session>>,
    objects: Arc<Mutex<Objects>>,
    peer_actor: Arc<Actor>,
) {
    let mut entropy = Entropy(0xb6);
    loop {
        let Ok(incoming) = link.accept_replica().await else {
            break;
        };
        let ReplicaIncoming::Custody(incoming) = incoming else {
            panic!("expected Custody replica stream");
        };
        let mut server = {
            let guard = session.lock().unwrap();
            incoming.qualify(&guard, REQUEST_BUDGET).unwrap()
        };
        while let Ok(Some(request)) = server.receive().await {
            let mut reply = {
                let mut s = session.lock().unwrap();
                let mut o = objects.lock().unwrap();
                request
                    .prepare_reply(
                        &mut s,
                        &mut *o,
                        CustodyReceiptSigner::device(&peer_actor.device),
                        &mut entropy,
                    )
                    .unwrap()
            };
            server = match poll_fn(|cx| {
                let guard = session.lock().unwrap();
                reply.poll_send(&guard, cx)
            })
            .await
            {
                Ok(next) => next,
                Err(_) => return,
            };
        }
    }
}

#[tokio::test]
async fn protection_driver_recheck_detects_loss_and_autonomously_repairs() {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        let owner_ep = TransportEndpoint::bind(builder()).await.unwrap();
        let cust_ep = TransportEndpoint::bind(builder()).await.unwrap();
        let owner = Actor::new(24, owner_ep.id());
        let custodian_actor = Actor::new(25, cust_ep.id());

        let (mut owner_session, _) = setup_actors_slice(&[&owner, &custodian_actor]);
        let mut owner_objects = Objects::default();
        let key = index();
        let (_, _, closure) = prepare_file_for_custody(
            &mut owner_session,
            &mut owner_objects,
            &owner,
            target(),
            &key,
            &[b"self-heal-part-a", b"self-heal-part-b"],
            OPERATION,
        );
        let missing_chunk = closure.content().body().objects().as_slice()[0];

        let mut entropy = Entropy(0x75);
        let custodian_key = Arc::new(CustodianSigningKey::generate(&mut entropy).unwrap());
        let owner_caller = owner.caller(owner_session.kernel().unwrap());
        owner_session
            .approve_recovery_target(
                &owner_caller,
                DESTINATION,
                RecoveryTargetSpec {
                    actor: CustodyActor::Custodian(custodian_key.custodian_id()),
                    durability: CustodyDurability::IndependentDurable,
                },
                &mut entropy,
            )
            .unwrap();
        owner_session
            .prepare_file_protection(&owner_caller, BACKUP, &closure, &mut entropy)
            .unwrap();

        let mut cust_session_val = ResourceSession::create(
            TestRepository::default(),
            CUSTODIAN_STORE,
            custodian_store_key(),
            &mut entropy,
        )
        .unwrap();
        for actor in [&custodian_actor, &owner] {
            cust_session_val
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
        {
            let cust_caller = custodian_actor.caller(cust_session_val.kernel().unwrap());
            cust_session_val
                .approve_local_custody(
                    &cust_caller,
                    DESTINATION,
                    LocalCustodySpec {
                        owner: owner.subject.user,
                        actor: CustodyActor::Custodian(custodian_key.custodian_id()),
                        durability: CustodyDurability::IndependentDurable,
                    },
                    &mut entropy,
                )
                .unwrap();
        }
        let cust_session = Arc::new(Mutex::new(cust_session_val));
        let cust_objects = Arc::new(Mutex::new(Objects {
            namespace: CUSTODIAN_STORE,
            ..Default::default()
        }));

        let ([owner_link, cust_link], w0, w1) = connect_authenticated(
            [&owner_ep, &cust_ep],
            [&owner, &custodian_actor],
            owner_session.kernel().unwrap(),
            &cust_session,
        )
        .await;
        let cust_srv = tokio::spawn(drive_custody_server_until_close(
            Arc::new(cust_link),
            cust_session.clone(),
            cust_objects.clone(),
            Some(Arc::clone(&custodian_key)),
        ));

        let mut targets = ProtectionTargets::new();
        let owner_conn = Arc::new(owner_link);
        targets
            .insert(
                owner_session.kernel().unwrap(),
                DESTINATION,
                Arc::clone(&owner_conn),
            )
            .unwrap();
        let mut driver = ProtectionDriver::new(
            &owner_session,
            &owner_caller,
            &key,
            targets,
            RESPONSE_BUDGET,
        )
        .unwrap();

        // Phase 1: Autonomous initial upload + verification.
        loop {
            let action = driver.next().await;
            if let Some(dispatch) = driver
                .advance(
                    action,
                    &mut owner_session,
                    &mut owner_objects,
                    &[],
                    &mut entropy,
                )
                .unwrap()
                && let ProtectionOutcome::Verified { status, .. } = dispatch.into_outcome()
            {
                assert_eq!(status.phase, FileProtectionPhase::ExtraReplicaVerified);
                break;
            }
        }

        // Physically delete a body chunk from custodian storage!
        cust_objects.lock().unwrap().remove(missing_chunk).unwrap();
        assert_eq!(
            driver
                .request_target_rechecks(&owner_session, DESTINATION)
                .unwrap(),
            1
        );

        // Phase 2: Driver detects loss (CheckFailed -> NeedsAttention), fires Changed,
        // automatically launches RepairAndVerify, and restores ExtraReplicaVerified!
        let mut saw_check_failed = false;
        let mut repaired = false;
        while !repaired {
            let action = driver.next().await;
            if let Some(dispatch) = driver
                .advance(
                    action,
                    &mut owner_session,
                    &mut owner_objects,
                    &[],
                    &mut entropy,
                )
                .unwrap()
            {
                match dispatch.into_outcome() {
                    ProtectionOutcome::Progressed(_) => {}
                    ProtectionOutcome::CheckFailed { status, .. } => {
                        assert_eq!(status.phase, FileProtectionPhase::NeedsAttention);
                        saw_check_failed = true;
                    }
                    ProtectionOutcome::Verified { status, .. } => {
                        assert!(saw_check_failed);
                        assert_eq!(status.phase, FileProtectionPhase::ExtraReplicaVerified);
                        repaired = true;
                    }
                    other => panic!(
                        "unexpected outcome during self-heal: {}",
                        match other {
                            ProtectionOutcome::Unavailable { .. } => "Unavailable",
                            ProtectionOutcome::Failed { .. } => "Failed",
                            _ => "Other",
                        }
                    ),
                }
            }
        }

        // Phase 3: Custodian revokes local custody; recheck sees CheckFailed and tests
        // retry deferral with resume_after + lock() cancellation without spinning.
        cust_objects.lock().unwrap().remove(missing_chunk).unwrap();
        {
            let mut cs = cust_session.lock().unwrap();
            let cc = custodian_actor.caller(cs.kernel().unwrap());
            cs.revoke_local_custody(&cc, DESTINATION, &mut entropy)
                .unwrap();
        }
        assert_eq!(
            driver
                .request_target_rechecks(&owner_session, DESTINATION)
                .unwrap(),
            1
        );
        loop {
            let action = driver.next().await;
            if let Some(dispatch) = driver
                .advance(
                    action,
                    &mut owner_session,
                    &mut owner_objects,
                    &[],
                    &mut entropy,
                )
                .unwrap()
            {
                match dispatch.into_outcome() {
                    ProtectionOutcome::Progressed(_) => {}
                    ProtectionOutcome::CheckFailed {
                        status,
                        mut attempt,
                    } => {
                        assert_eq!(status.phase, FileProtectionPhase::NeedsAttention);
                        assert!(attempt.retry(&owner_session).unwrap());
                        driver.waits_mut().resume_after(
                            *attempt,
                            tokio::time::sleep(std::time::Duration::from_millis(20)),
                        );
                        break;
                    }
                    ProtectionOutcome::Verified { .. } => {
                        panic!("revoked custodian with missing chunk should not verify")
                    }
                    ProtectionOutcome::Unavailable { .. } | ProtectionOutcome::Failed { .. } => {
                        panic!("expected CheckFailed on missing chunk recheck")
                    }
                }
            }
        }
        // Deferred RepairAndVerify hits Unavailable (custodian revoked custody service).
        loop {
            let action = driver.next().await;
            if let Some(dispatch) = driver
                .advance(
                    action,
                    &mut owner_session,
                    &mut owner_objects,
                    &[],
                    &mut entropy,
                )
                .unwrap()
            {
                match dispatch.into_outcome() {
                    ProtectionOutcome::Progressed(_) => {}
                    ProtectionOutcome::Unavailable { mut attempt } => {
                        assert!(attempt.retry(&owner_session).unwrap());
                        driver.waits_mut().resume_after(
                            *attempt,
                            tokio::time::sleep(std::time::Duration::from_secs(60)),
                        );
                        break;
                    }
                    ProtectionOutcome::Verified { .. } => panic!("cannot repair revoked custodian"),
                    ProtectionOutcome::CheckFailed { .. } => panic!("expected Unavailable upload"),
                    ProtectionOutcome::Failed { error, .. } => panic!("unexpected error: {error}"),
                }
            }
        }
        // Locking owner session wakes driver immediately without waiting 60s.
        owner_session.lock().unwrap();
        assert!(matches!(driver.next().await, ProtectionAction::Changed));

        drop(driver);
        drop(owner_conn);
        cust_srv.await.unwrap();
        w0.abort();
        w1.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn protection_driver_cancels_in_flight_on_revoke_and_peer_retirement() {
    tokio::time::timeout(std::time::Duration::from_secs(15), async {
        let owner_ep = TransportEndpoint::bind(builder()).await.unwrap();
        let peer_ep = TransportEndpoint::bind(builder()).await.unwrap();
        let owner = Actor::new(26, owner_ep.id());
        let (peer, enroll_peer) = make_peer_device(&owner, peer_ep.id(), 121);
        let enroll_id = protocol_types::UserControlId::from_object_id(enroll_peer.object_id());
        let other = Actor::new(28, peer_ep.id());

        let (mut owner_session, _) =
            setup_actors_with_control(&[&owner, &other], Some(&enroll_peer));
        let mut owner_objects = Objects::default();
        let key = index();
        let (_, _, closure) = prepare_file_for_custody(
            &mut owner_session,
            &mut owner_objects,
            &owner,
            target(),
            &key,
            &[b"cancel-on-retire"],
            OPERATION,
        );
        let mut entropy = Entropy(0x78);
        let owner_caller = owner.caller(owner_session.kernel().unwrap());
        owner_session
            .approve_recovery_target(
                &owner_caller,
                DESTINATION,
                RecoveryTargetSpec {
                    actor: CustodyActor::PeerDevice(peer.subject),
                    durability: CustodyDurability::IndependentDurable,
                },
                &mut entropy,
            )
            .unwrap();
        owner_session
            .prepare_file_protection(&owner_caller, BACKUP, &closure, &mut entropy)
            .unwrap();

        let mut peer_session_val = ResourceSession::create(
            TestRepository::default(),
            LocalStoreId::from_bytes([0x85; 32]),
            LocalStoreKey::from_bytes([0x86; 32]),
            &mut entropy,
        )
        .unwrap();
        peer_session_val
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis: Box::new(owner.genesis.clone()),
                    expected_user: owner.subject.user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut entropy,
            )
            .unwrap();
        peer_session_val
            .apply_control(
                ControlTransition::ObserveUser(Box::new(enroll_peer)),
                &mut entropy,
            )
            .unwrap();
        let peer_session = Arc::new(Mutex::new(peer_session_val));

        let ([owner_link, peer_link], w0, w1) = connect_authenticated(
            [&owner_ep, &peer_ep],
            [&owner, &peer],
            owner_session.kernel().unwrap(),
            &peer_session,
        )
        .await;

        // Server accepts the stream and holds it open without replying.
        let stalled_server = tokio::spawn(async move {
            let _incoming = accept_custody(&peer_link).await;
            tokio::time::sleep(std::time::Duration::from_secs(30)).await;
            drop(peer_link);
        });

        let mut targets = ProtectionTargets::new();
        let owner_conn = Arc::new(owner_link);
        targets
            .insert(
                owner_session.kernel().unwrap(),
                DESTINATION,
                Arc::clone(&owner_conn),
            )
            .unwrap();
        let mut driver = ProtectionDriver::new(
            &owner_session,
            &owner_caller,
            &key,
            targets,
            RESPONSE_BUDGET,
        )
        .unwrap();

        // Advance until the upload request is parked in an active QUIC exchange wait.
        loop {
            let action = driver.next().await;
            if let Some(dispatch) = driver
                .advance(
                    action,
                    &mut owner_session,
                    &mut owner_objects,
                    &[],
                    &mut entropy,
                )
                .unwrap()
                && matches!(
                    dispatch.into_outcome(),
                    ProtectionOutcome::Progressed(peer_transport::ProtectionProgress::NeedsNetwork)
                )
                && !driver.waits_mut().is_empty()
            {
                break;
            }
        }
        assert!(!driver.waits_mut().is_empty());

        // Retiring the peer device immediately wakes Changed and cancels the stalled upload wait!
        let retire = sign_user_device_record(
            &owner,
            enroll_id,
            replica_kernel::identity::DeviceChanges {
                enroll: vec![],
                retire: protocol_types::CanonicalSet::new(vec![peer.subject.device]),
                next_manager: None,
            },
            28,
        );
        owner_session
            .apply_control(
                ControlTransition::ObserveUser(Box::new(retire)),
                &mut entropy,
            )
            .unwrap();
        let action = driver.next().await;
        assert!(matches!(action, ProtectionAction::Changed));
        driver
            .advance(
                action,
                &mut owner_session,
                &mut owner_objects,
                &[],
                &mut entropy,
            )
            .unwrap();
        assert!(driver.waits_mut().is_empty());

        stalled_server.abort();
        drop(driver);
        drop(owner_conn);
        w0.abort();
        w1.abort();
    })
    .await
    .unwrap();
}
