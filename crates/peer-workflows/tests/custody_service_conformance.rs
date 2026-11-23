#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]
#![cfg(not(target_arch = "wasm32"))]

use std::cell::RefCell;
use std::rc::Rc;

use peer_workflows::{
    CustodyReceiptSigner, FileContentRef, FileWriteIntent, IntentError, LocalCustodyPhase,
    LocalCustodySpec, RecoveryTargetSpec, ResourceSession, ValidatedFileRecoveryClosure,
    open_cold_custody_bundle,
};
use protocol_crypto::{
    CustodianSigner, CustodianSigningKey, DeviceSigner, DeviceSigningKey, DomainIndexKey,
    HpkeReceivingKey, ManagementSigningKey, verify_custody_receipt_signature,
};
use protocol_types::cipher::CipherObjectV1;
use protocol_types::control::ControlScope;
use protocol_types::recovery::{CustodyActor, CustodyDurability, EncryptedRecoveryBundleV1};
use protocol_types::replication::{
    CustodyOfferV1, RecoveryCustodyRequest, RecoveryCustodyResponse, ReplicaCustodyRequest,
    ReplicaCustodyResponse, ReplicaCustodyScope, SessionRole,
};
use protocol_types::{
    BackupId, CanonicalSet, EndpointId, FactId, FileVersionId, ObjectId, OperationId,
    RecoveryTargetId, RetentionRootId, UserControlId,
};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::objects::{ManifestNode, ManifestPosition, seal_chunk, seal_manifest};
use replica_kernel::replication::{AuthenticatedConnection, prove_recovery_session};
use replica_kernel::repository::ObjectRepository;
use replica_kernel::retention::{ProtectionReason, RetentionError};
use replica_kernel::{
    Appointment, ControlRecord, ControlTransition, DeviceSession, FileReadRequest, Kernel,
    RecoverySession, Subject,
};

mod support;
#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;

use support::imports::index;
use support::objects::CountObjects;
use support::*;

const DESTINATION: RecoveryTargetId = RecoveryTargetId::from_bytes([0x71; 32]);
const BACKUP: BackupId = BackupId::from_bytes([0x72; 32]);
const OPERATION: OperationId = OperationId::from_bytes([0x73; 32]);

fn make_empty_root_or_chunk(
    session: &mut ResourceSession<TestRepository>,
    objects: &mut impl ObjectRepository,
    owner: &Actor,
    key: &DomainIndexKey,
    with_chunk: bool,
    entropy: &mut Entropy,
) -> (
    FactId,
    FileVersionId,
    EncryptedRecoveryBundleV1,
    Vec<(ObjectId, CipherObjectV1)>,
    CipherObjectV1,
) {
    let mut ordered_objects = Vec::new();
    let node = if with_chunk {
        let chunk = seal_chunk(key, b"custody-protected-payload", entropy).unwrap();
        session
            .cache_object(objects, &chunk.object, entropy)
            .unwrap();
        ordered_objects.push((chunk.object.id(), chunk.object.clone()));
        ManifestNode::Leaf(vec![chunk.descriptor])
    } else {
        ManifestNode::EmptyRoot
    };
    let root = seal_manifest(DOMAIN, &node, ManifestPosition::Root, entropy).unwrap();
    session
        .cache_object(objects, &root.object, entropy)
        .unwrap();
    ordered_objects.insert(0, (root.object.id(), root.object));
    let content = FileContentRef::new(root.descriptor).unwrap();

    let caller = owner.caller(session.kernel().unwrap());
    session
        .cache_current_domain_index_key(&caller, DOMAIN, &owner.receiving, entropy)
        .unwrap();
    let mut service = service();
    service
        .submit(
            session,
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
    service
        .prepare(session, &caller, OPERATION, entropy)
        .unwrap();
    let prepared = service
        .prepare_admission(session, &caller, OPERATION, &owner.device, entropy)
        .unwrap();
    let fact_id = prepared.fact().id();
    let version = FileVersionId::from_fact_id(fact_id);
    let mut validation = service
        .begin_file_commit(session, objects, &caller, OPERATION, prepared, key)
        .unwrap();
    while service
        .advance_file_commit(session, objects, &caller, &mut validation)
        .unwrap()
        .is_some()
    {}
    service
        .commit_validated_file(session, objects, &caller, validation, entropy)
        .unwrap();

    let mut check = session
        .open_file_body_check(
            objects,
            &caller,
            FileReadRequest {
                target: target(),
                version: fact_id,
                proofs: &[],
            },
            key,
        )
        .unwrap();
    while session
        .check_file_body(objects, &caller, &mut check)
        .unwrap()
        .is_some()
    {}
    let closure: ValidatedFileRecoveryClosure = session
        .finish_file_recovery_closure_check(objects, &caller, check)
        .unwrap();

    session
        .approve_recovery_target(
            &caller,
            DESTINATION,
            RecoveryTargetSpec {
                actor: CustodyActor::Custodian(
                    CustodianSigningKey::generate(entropy)
                        .unwrap()
                        .custodian_id(),
                ),
                durability: CustodyDurability::IndependentDurable,
            },
            entropy,
        )
        .unwrap();
    let status = session
        .prepare_file_protection(&caller, BACKUP, &closure, entropy)
        .unwrap();
    assert_eq!(status.version, version);
    let bundle = session
        .read_file_protection_bundle(&caller, target(), version)
        .unwrap();
    let decoy = seal_chunk(key, b"unrelated-out-of-closure-object", entropy)
        .unwrap()
        .object;
    (fact_id, version, bundle, ordered_objects, decoy)
}

fn clone_repo(repo: &TestRepository) -> TestRepository {
    TestRepository {
        records: Rc::new(RefCell::new(repo.records.borrow().clone())),
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
fn connect_subjects(
    a_kernel: &Kernel,
    a_subject: Subject,
    a_endpoint: EndpointId,
    a_key: &DeviceSigningKey,
    b_kernel: &Kernel,
    b_subject: Subject,
    b_endpoint: EndpointId,
    b_key: &DeviceSigningKey,
) -> (
    (AuthenticatedConnection, DeviceSession),
    (AuthenticatedConnection, DeviceSession),
) {
    let conn_a = AuthenticatedConnection::new(a_endpoint, b_endpoint, SessionRole::Initiator);
    let conn_b = AuthenticatedConnection::new(b_endpoint, a_endpoint, SessionRole::Responder);
    let mut entropy = Entropy(0x91);
    let caller_a = a_kernel.authenticate(a_subject, a_key).unwrap();
    let caller_b = b_kernel.authenticate(b_subject, b_key).unwrap();
    let start_a = a_kernel
        .begin_device_session(&caller_a, &conn_a, PROFILE, b_subject, &mut entropy)
        .unwrap();
    let start_b = b_kernel
        .begin_device_session(&caller_b, &conn_b, PROFILE, a_subject, &mut entropy)
        .unwrap();
    let hello_a = start_a.hello().clone();
    let pending_a = a_kernel
        .prove_device_session(start_a, start_b.hello(), a_key)
        .unwrap();
    let pending_b = b_kernel
        .prove_device_session(start_b, &hello_a, b_key)
        .unwrap();
    let proof_a = pending_a.proof().clone();
    let sess_a = a_kernel
        .finish_device_session(pending_a, pending_b.proof())
        .unwrap();
    let sess_b = b_kernel.finish_device_session(pending_b, &proof_a).unwrap();
    ((conn_a, sess_a), (conn_b, sess_b))
}

fn connect_recovery(
    verifier_kernel: &Kernel,
    owner: &Actor,
    prover_endpoint: EndpointId,
    verifier_endpoint: EndpointId,
) -> (AuthenticatedConnection, RecoverySession) {
    let conn =
        AuthenticatedConnection::new(verifier_endpoint, prover_endpoint, SessionRole::Responder);
    let prover_conn =
        AuthenticatedConnection::new(prover_endpoint, verifier_endpoint, SessionRole::Initiator);
    let mut entropy = Entropy(0x95);
    let start = verifier_kernel
        .begin_recovery_session(&conn, PROFILE, owner.subject.user, &mut entropy)
        .unwrap();
    let proof =
        prove_recovery_session(&prover_conn, PROFILE, start.challenge(), &owner.root).unwrap();
    let session = verifier_kernel
        .finish_recovery_session(start, &proof)
        .unwrap();
    (conn, session)
}

struct Scenario {
    id: usize,
    owner: Actor,
    custodian_actor: Actor,
    custodian_key: Option<CustodianSigningKey>,
    peer_key: Option<DeviceSigningKey>,
    peer_endpoint: EndpointId,
    initial_custodian_repo: TestRepository,
    uploader_repo: TestRepository,
    custodian_subject: Subject,
    target_version: FileVersionId,
    offer: CustodyOfferV1,
    conflicting_offer: CustodyOfferV1,
    ordered_objects: Vec<(ObjectId, CipherObjectV1)>,
    decoy_object: CipherObjectV1,
    retire_uploader: Option<ControlRecord<DeviceChanges>>,
    expected_actor: CustodyActor,
}

struct Fixtures {
    scenarios: Vec<Scenario>,
}

impl Fixtures {
    fn new() -> Self {
        let mut scenarios = Vec::with_capacity(2);

        // Scenario 0: External non-member Custodian, 2 objects (root manifest + chunk).
        {
            let owner = Actor::new(10);
            let custodian_actor = Actor::new(20);
            let mut entropy = Entropy(0x31);
            let key = index();
            let custodian_key = CustodianSigningKey::generate(&mut entropy).unwrap();
            let custodian_id = custodian_key.custodian_id();

            let (mut owner_session, _) = setup_repository_ready(
                TestRepository::default(),
                &[&owner, &custodian_actor],
                0xf0,
            );
            let mut owner_objects = CountObjects::default();
            let (_, version, bundle, ordered_objects, decoy_object) = make_empty_root_or_chunk(
                &mut owner_session,
                &mut owner_objects,
                &owner,
                &key,
                true,
                &mut entropy,
            );
            let body_objects =
                CanonicalSet::new(ordered_objects.iter().map(|(id, _)| *id).collect());
            let offer = CustodyOfferV1 {
                profile: PROFILE,
                destination: DESTINATION,
                target: target(),
                version,
                backup: BACKUP,
                bundle: bundle.clone(),
                body_objects: body_objects.clone(),
            };
            let mut wrong_bundle = bundle;
            wrong_bundle.context.backup = BackupId::from_bytes([0xee; 32]);
            let conflicting_offer = CustodyOfferV1 {
                profile: PROFILE,
                destination: DESTINATION,
                target: target(),
                version,
                backup: BACKUP,
                bundle: wrong_bundle,
                body_objects,
            };

            // External non-member custodian repository holds UserControl identities ONLY.
            // Zero Space genesis, zero domain membership, zero read keys!
            let custodian_repo = TestRepository::default();
            let mut custodian_session =
                ResourceSession::create(custodian_repo.clone(), STORE, store_key(), &mut entropy)
                    .unwrap();
            for actor in [&custodian_actor, &owner] {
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
            assert!(
                custodian_session
                    .kernel()
                    .unwrap()
                    .authority(DOMAIN)
                    .is_err()
            );
            drop(custodian_session);

            scenarios.push(Scenario {
                id: 0,
                custodian_subject: custodian_actor.subject,
                peer_endpoint: custodian_actor.genesis.device.endpoint,
                uploader_repo: owner_session.into_repository(),
                owner,
                custodian_actor,
                custodian_key: Some(custodian_key),
                peer_key: None,
                initial_custodian_repo: custodian_repo,
                target_version: version,
                offer,
                conflicting_offer,
                ordered_objects,
                decoy_object,
                retire_uploader: None,
                expected_actor: CustodyActor::Custodian(custodian_id),
            });
        }

        // Scenario 1: Same-user PeerDevice custodian (Device B holds backups for Device A), 1 object.
        {
            let owner = Actor::new(40);
            let custodian_actor = Actor::new(50);
            let mut entropy = Entropy(0x61);
            let key = index();
            let device_b_key = DeviceSigningKey::generate(&mut entropy).unwrap();
            let device_b_recv = HpkeReceivingKey::generate(&mut entropy).unwrap();
            let device_b_endpoint = EndpointId::from_bytes([0x66; 32]);
            let reg_b = DeviceRegistration::sign(
                owner.subject.user,
                device_b_endpoint,
                device_b_recv.public_key(),
                &device_b_key,
            )
            .unwrap();
            let enroll_b = user_record(
                &owner,
                owner.genesis.id(),
                DeviceChanges {
                    enroll: vec![reg_b],
                    retire: CanonicalSet::new(vec![]),
                    next_manager: None,
                },
                1,
            );
            let enrolled_b_id = UserControlId::from_object_id(enroll_b.object_id());
            let next_manager_key = ManagementSigningKey::generate(
                ControlScope::User(owner.subject.user),
                &mut entropy,
            )
            .unwrap();
            let device_b_subject = Subject {
                user: owner.subject.user,
                device: device_b_key.device_id(),
            };
            let retire_a = user_record(
                &owner,
                enrolled_b_id,
                DeviceChanges {
                    enroll: vec![],
                    retire: CanonicalSet::new(vec![owner.subject.device]),
                    next_manager: Some(
                        Appointment::new(1, device_b_subject, &next_manager_key).unwrap(),
                    ),
                },
                2,
            );

            let (mut owner_session, manager) =
                setup_repository_ready(TestRepository::default(), &[&owner], 0xf0);
            owner_session
                .apply_control(
                    ControlTransition::ObserveUser(Box::new(enroll_b.clone())),
                    &mut entropy,
                )
                .unwrap();
            make_ready(&mut owner_session, &owner, &manager, vec![]);
            let mut owner_objects = CountObjects::default();
            let (_, version, bundle, ordered_objects, decoy_object) = make_empty_root_or_chunk(
                &mut owner_session,
                &mut owner_objects,
                &owner,
                &key,
                false,
                &mut entropy,
            );
            let body_objects =
                CanonicalSet::new(ordered_objects.iter().map(|(id, _)| *id).collect());
            let offer = CustodyOfferV1 {
                profile: PROFILE,
                destination: DESTINATION,
                target: target(),
                version,
                backup: BACKUP,
                bundle: bundle.clone(),
                body_objects: body_objects.clone(),
            };
            let mut wrong_bundle = bundle;
            wrong_bundle.context.backup = BackupId::from_bytes([0xee; 32]);
            let conflicting_offer = CustodyOfferV1 {
                profile: PROFILE,
                destination: DESTINATION,
                target: target(),
                version,
                backup: BACKUP,
                bundle: wrong_bundle,
                body_objects,
            };

            let custodian_subject = Subject {
                user: owner.subject.user,
                device: device_b_key.device_id(),
            };
            let custodian_repo = TestRepository::default();
            let mut custodian_session =
                ResourceSession::create(custodian_repo.clone(), STORE, store_key(), &mut entropy)
                    .unwrap();
            custodian_session
                .apply_control(
                    ControlTransition::InitializeUser {
                        genesis: Box::new(owner.genesis.clone()),
                        expected_user: owner.subject.user,
                        expected_profile: IDENTITY_PROFILE,
                    },
                    &mut entropy,
                )
                .unwrap();
            custodian_session
                .apply_control(
                    ControlTransition::ObserveUser(Box::new(enroll_b)),
                    &mut entropy,
                )
                .unwrap();
            let b_caller = custodian_session
                .kernel()
                .unwrap()
                .authenticate(custodian_subject, &device_b_key)
                .unwrap();
            custodian_session
                .approve_local_custody(
                    &b_caller,
                    DESTINATION,
                    LocalCustodySpec {
                        owner: owner.subject.user,
                        actor: CustodyActor::PeerDevice(custodian_subject),
                        durability: CustodyDurability::IndependentDurable,
                    },
                    &mut entropy,
                )
                .unwrap();
            drop(custodian_session);

            scenarios.push(Scenario {
                id: 1,
                custodian_subject,
                peer_endpoint: device_b_endpoint,
                uploader_repo: owner_session.into_repository(),
                owner,
                custodian_actor,
                custodian_key: None,
                peer_key: Some(device_b_key),
                initial_custodian_repo: custodian_repo,
                target_version: version,
                offer,
                conflicting_offer,
                ordered_objects,
                decoy_object,
                retire_uploader: Some(retire_a),
                expected_actor: CustodyActor::PeerDevice(custodian_subject),
            });
        }

        Self { scenarios }
    }
}

struct Replay {
    custodian_repo: TestRepository,
    custodian_session: ResourceSession<TestRepository>,
    custodian_objects: CountObjects,
    uploader_session_guard: ResourceSession<TestRepository>,
    conn_to_uploader: AuthenticatedConnection,
    session_with_uploader: DeviceSession,
    _uploader_side_conn: AuthenticatedConnection,
    _uploader_side_session: DeviceSession,
    uploader_active: bool,
    accepted: bool,
    obj_mask: i64,
    receipt: bool,
    result: i64,
}

impl Replay {
    fn new(scenario: &Scenario) -> Self {
        let custodian_repo = clone_repo(&scenario.initial_custodian_repo);
        let custodian_session = ResourceSession::open(
            custodian_repo.clone(),
            STORE,
            store_key(),
            &mut Entropy(0xd1),
        )
        .unwrap();
        let uploader_session_guard = ResourceSession::open(
            clone_repo(&scenario.uploader_repo),
            STORE,
            store_key(),
            &mut Entropy(0xd2),
        )
        .unwrap();
        let peer_signing_key = match scenario.id {
            0 => &scenario.custodian_actor.device,
            _ => scenario.peer_key.as_ref().unwrap(),
        };
        let (
            (uploader_side_conn, uploader_side_session),
            (conn_to_uploader, session_with_uploader),
        ) = connect_subjects(
            uploader_session_guard.kernel().unwrap(),
            scenario.owner.subject,
            scenario.owner.genesis.device.endpoint,
            &scenario.owner.device,
            custodian_session.kernel().unwrap(),
            scenario.custodian_subject,
            scenario.peer_endpoint,
            peer_signing_key,
        );
        Self {
            custodian_repo,
            custodian_session,
            custodian_objects: CountObjects::default(),
            uploader_session_guard,
            conn_to_uploader,
            session_with_uploader,
            _uploader_side_conn: uploader_side_conn,
            _uploader_side_session: uploader_side_session,
            uploader_active: true,
            accepted: false,
            obj_mask: 0,
            receipt: false,
            result: -1,
        }
    }

    fn custodian_caller(&self, scenario: &Scenario) -> replica_kernel::Caller {
        let key = match scenario.id {
            0 => &scenario.custodian_actor.device,
            _ => scenario.peer_key.as_ref().unwrap(),
        };
        self.custodian_session
            .kernel()
            .unwrap()
            .authenticate(scenario.custodian_subject, key)
            .unwrap()
    }

    fn scope(&self) -> ReplicaCustodyScope {
        ReplicaCustodyScope {
            destination: DESTINATION,
            backup: BACKUP,
        }
    }

    fn serve_live(
        &mut self,
        scenario: &Scenario,
        request: ReplicaCustodyRequest,
        entropy: &mut Entropy,
    ) -> Result<ReplicaCustodyResponse, peer_workflows::IntentError> {
        let scope = self.scope();
        match (&scenario.custodian_key, &scenario.peer_key) {
            (Some(custodian_key), None) => self.custodian_session.serve_replica_custody_request(
                &self.session_with_uploader,
                &self.conn_to_uploader,
                &mut self.custodian_objects,
                CustodyReceiptSigner::custodian(custodian_key),
                scope,
                request,
                entropy,
            ),
            (None, Some(peer_key)) => self.custodian_session.serve_replica_custody_request(
                &self.session_with_uploader,
                &self.conn_to_uploader,
                &mut self.custodian_objects,
                CustodyReceiptSigner::device(peer_key),
                scope,
                request,
                entropy,
            ),
            _ => unreachable!(),
        }
    }

    fn apply(&mut self, scenario: &Scenario, event: [i64; 4]) {
        let mut entropy = Entropy(
            0xa0_u8
                .wrapping_add(u8::try_from(event[0]).unwrap())
                .wrapping_add(u8::try_from(event[1]).unwrap()),
        );
        let action = event[0];
        let arg = event[1];
        let caller = self.custodian_caller(scenario);

        match action {
            // Approve(mode)
            1 => {
                let durability = if arg == 0 {
                    CustodyDurability::IndependentDurable
                } else {
                    CustodyDurability::SameDeviceOrDisk
                };
                let outcome = self.custodian_session.approve_local_custody(
                    &caller,
                    DESTINATION,
                    LocalCustodySpec {
                        owner: scenario.owner.subject.user,
                        actor: scenario.expected_actor,
                        durability,
                    },
                    &mut entropy,
                );
                self.result = i64::from(outcome.is_ok());
            }
            // Revoke
            2 => {
                let outcome =
                    self.custodian_session
                        .revoke_local_custody(&caller, DESTINATION, &mut entropy);
                self.result = i64::from(outcome.is_ok());
            }
            // Retire
            3 => {
                let retire = scenario.retire_uploader.as_ref().unwrap().clone();
                self.custodian_session
                    .apply_control(
                        ControlTransition::ObserveUser(Box::new(retire)),
                        &mut entropy,
                    )
                    .unwrap();
                self.uploader_active = false;
                self.result = 1;
            }
            // Offer(mode)
            4 => {
                let offer = if arg == 0 {
                    scenario.offer.clone()
                } else {
                    scenario.conflicting_offer.clone()
                };
                match self.serve_live(
                    scenario,
                    ReplicaCustodyRequest::Offer(Box::new(offer)),
                    &mut entropy,
                ) {
                    Err(_) | Ok(ReplicaCustodyResponse::Unavailable) => self.result = 0,
                    Ok(ReplicaCustodyResponse::NeedBodyObject(id)) => {
                        assert!(
                            scenario
                                .ordered_objects
                                .iter()
                                .any(|(obj_id, _)| *obj_id == id)
                        );
                        self.accepted = true;
                        self.result = 2;
                    }
                    Ok(ReplicaCustodyResponse::Receipt(receipt)) => {
                        verify_custody_receipt_signature(&receipt).unwrap();
                        assert_eq!(receipt.claim.backup, BACKUP);
                        self.accepted = true;
                        self.receipt = true;
                        self.result = 3;
                    }
                    Ok(_) => panic!("unexpected custody Offer reply"),
                }
            }
            // Supply(idx)
            5 => {
                let object = match arg {
                    0 => scenario.ordered_objects[0].1.clone(),
                    1 => scenario
                        .ordered_objects
                        .get(1)
                        .map(|(_, obj)| obj.clone())
                        .unwrap_or_else(|| scenario.decoy_object.clone()),
                    2 => scenario.decoy_object.clone(),
                    _ => panic!("unexpected supply index {arg}"),
                };
                match self.serve_live(
                    scenario,
                    ReplicaCustodyRequest::SupplyBodyObject(Box::new(object)),
                    &mut entropy,
                ) {
                    Err(_) | Ok(ReplicaCustodyResponse::Unavailable) => self.result = 0,
                    Ok(ReplicaCustodyResponse::NeedBodyObject(id)) => {
                        if let Some(pos) = scenario
                            .ordered_objects
                            .iter()
                            .position(|(obj_id, _)| *obj_id == id)
                        {
                            assert_ne!(i64::try_from(pos).unwrap(), arg);
                        }
                        if arg == 0 {
                            self.obj_mask |= 1;
                        } else if arg == 1 && scenario.ordered_objects.len() == 2 {
                            self.obj_mask |= 2;
                        }
                        self.result = 2;
                    }
                    Ok(ReplicaCustodyResponse::Receipt(receipt)) => {
                        verify_custody_receipt_signature(&receipt).unwrap();
                        assert_eq!(receipt.claim.destination, DESTINATION);
                        assert_eq!(receipt.claim.backup, BACKUP);
                        if arg == 0 {
                            self.obj_mask |= 1;
                        } else if arg == 1 && scenario.ordered_objects.len() == 2 {
                            self.obj_mask |= 2;
                        }
                        self.receipt = true;
                        self.result = 3;
                    }
                    Ok(_) => panic!("unexpected custody SupplyBodyObject reply"),
                }
            }
            // LiveCheck(kind)
            6 => {
                let req = match arg {
                    0 => ReplicaCustodyRequest::CheckBundle,
                    1 => ReplicaCustodyRequest::CheckBodyObject(scenario.ordered_objects[0].0),
                    2 => {
                        let id = scenario
                            .ordered_objects
                            .get(1)
                            .map(|(id, _)| *id)
                            .unwrap_or_else(|| scenario.decoy_object.id());
                        ReplicaCustodyRequest::CheckBodyObject(id)
                    }
                    _ => panic!("unexpected live check kind {arg}"),
                };
                match self.serve_live(scenario, req, &mut entropy) {
                    Ok(ReplicaCustodyResponse::Bundle(bundle)) => {
                        assert_eq!(bundle.id(), scenario.offer.bundle.id());
                        self.result = 1;
                    }
                    Ok(ReplicaCustodyResponse::BodyObject(obj)) => {
                        let expected_id =
                            scenario.ordered_objects[usize::try_from(arg - 1).unwrap()].0;
                        assert_eq!(obj.id(), expected_id);
                        self.result = 1;
                    }
                    Ok(ReplicaCustodyResponse::Unavailable) | Err(_) => self.result = 0,
                    Ok(_) => panic!("unexpected custody LiveCheck reply"),
                }
            }
            // ColdFetch(kind)
            7 => {
                let (conn, rec_sess) = connect_recovery(
                    self.custodian_session.kernel().unwrap(),
                    &scenario.owner,
                    EndpointId::from_bytes([0xee; 32]),
                    scenario.peer_endpoint,
                );
                let target_idx = if scenario.ordered_objects.len() == 2 {
                    1
                } else {
                    0
                };
                let target_obj_id = scenario.ordered_objects[target_idx].0;
                let req = match arg {
                    0 => RecoveryCustodyRequest::Inventory,
                    1 => RecoveryCustodyRequest::Bundle {
                        destination: DESTINATION,
                        backup: BACKUP,
                    },
                    2 => RecoveryCustodyRequest::BodyObject {
                        destination: DESTINATION,
                        backup: BACKUP,
                        object: target_obj_id,
                    },
                    _ => panic!("unexpected cold fetch kind {arg}"),
                };
                let resp = self
                    .custodian_session
                    .serve_recovery_custody_request(
                        &rec_sess,
                        &conn,
                        &mut self.custodian_objects,
                        req,
                    )
                    .unwrap();
                match (arg, resp) {
                    (0, RecoveryCustodyResponse::Inventory(inv)) => {
                        if self.accepted {
                            assert_eq!(inv.len(), 1);
                            assert_eq!(inv.as_slice()[0].backup, BACKUP);
                            self.result = 1;
                        } else {
                            assert!(inv.is_empty());
                            self.result = 0;
                        }
                    }
                    (1, RecoveryCustodyResponse::Bundle(bundle)) => {
                        let entry = protocol_types::replication::CustodyBackupEntryV1 {
                            destination: DESTINATION,
                            backup: BACKUP,
                            target: target(),
                            version: scenario.target_version,
                            bundle_object: bundle.id(),
                        };
                        let opened = open_cold_custody_bundle(
                            &scenario.owner.root,
                            IDENTITY_PROFILE,
                            PROFILE,
                            scenario.owner.subject.user,
                            &entry,
                            &bundle,
                        )
                        .unwrap();
                        assert_eq!(opened.target(), target());
                        self.result = 1;
                    }
                    (2, RecoveryCustodyResponse::BodyObject(cipher)) => {
                        assert_eq!(cipher.id(), target_obj_id);
                        self.result = 1;
                    }
                    (_, RecoveryCustodyResponse::Unavailable) => self.result = 0,
                    _ => panic!("unexpected cold recovery reply"),
                }
            }
            // LoseObject
            8 => {
                let lost_id = scenario.ordered_objects[1].0;
                self.custodian_objects.remove(lost_id).unwrap();
                self.obj_mask &= 1;
                self.result = 1;
            }
            // Recover (cold session reopen)
            9 => {
                self.custodian_session = ResourceSession::open(
                    self.custodian_repo.clone(),
                    STORE,
                    store_key(),
                    &mut entropy,
                )
                .unwrap();
                let peer_signing_key = match scenario.id {
                    0 => &scenario.custodian_actor.device,
                    _ => scenario.peer_key.as_ref().unwrap(),
                };
                let (
                    (uploader_side_conn, uploader_side_session),
                    (conn_to_uploader, session_with_uploader),
                ) = connect_subjects(
                    self.uploader_session_guard.kernel().unwrap(),
                    scenario.owner.subject,
                    scenario.owner.genesis.device.endpoint,
                    &scenario.owner.device,
                    self.custodian_session.kernel().unwrap(),
                    scenario.custodian_subject,
                    scenario.peer_endpoint,
                    peer_signing_key,
                );
                self._uploader_side_conn = uploader_side_conn;
                self._uploader_side_session = uploader_side_session;
                self.conn_to_uploader = conn_to_uploader;
                self.session_with_uploader = session_with_uploader;
                self.result = 1;
            }
            _ => panic!("unknown custody-service action {action}"),
        }
    }

    fn observation(&mut self, scenario: &Scenario) -> [i64; 9] {
        let caller = self.custodian_caller(scenario);
        let (approval, service_active) = match self
            .custodian_session
            .local_custody_status(&caller, DESTINATION)
        {
            Err(_) => (0, 0),
            Ok(status) => (
                match status.phase {
                    LocalCustodyPhase::Approved => 1,
                    LocalCustodyPhase::Revoked => 2,
                },
                i64::from(status.active),
            ),
        };

        let kernel = self.custodian_session.kernel().unwrap();
        // Custodian NEVER has any Space authority or index keys!
        assert!(kernel.authority(DOMAIN).is_err());
        let expected_space_secrets = 0;

        // Accepted custody bundles must ALWAYS protect their body closure root in Retention,
        // even after destination revocation or peer retirement.
        let root_id =
            RetentionRootId::for_custody_bundle(scenario.owner.subject.user, DESTINATION, BACKUP);
        let retention = self.custodian_session.retention().unwrap();
        let has_root = match retention.protection_root(root_id) {
            Some(root) => {
                assert_eq!(root.reason, ProtectionReason::RecoveryMaterial);
                assert_eq!(root.objects, scenario.offer.body_objects);
                true
            }
            None => false,
        };
        if has_root {
            if self.receipt {
                let plan = self
                    .custodian_session
                    .plan_collection(&scenario.offer.body_objects)
                    .unwrap();
                assert_eq!(plan.objects().len(), 0);
            } else {
                assert!(matches!(
                    self.custodian_session
                        .plan_collection(&scenario.offer.body_objects),
                    Err(IntentError::Retention(RetentionError::IncompleteClosure(_)))
                ));
            }
        }

        [
            approval,
            service_active,
            i64::from(self.uploader_active),
            i64::from(self.accepted),
            self.obj_mask,
            i64::from(self.receipt),
            i64::from(has_root),
            expected_space_secrets,
            self.result,
        ]
    }
}

#[test]
#[ignore = "requires TLC workflow graph; run node verification/custody-service/check.mjs through mise"]
fn replays_tlc_custody_service_graph() {
    let path =
        std::env::var_os("NOOSALT_CUSTODY_SERVICE_TRACES").expect("missing custody-service graph");
    let counts = trace_replay::replay::<_, 9>(path, Fixtures::new, |fixtures, trace| {
        let scenario = &fixtures.scenarios[usize::try_from(trace[0].event[1]).unwrap()];
        let mut replay = Replay::new(scenario);
        for (index, step) in trace.iter().enumerate() {
            if index > 0 {
                replay.apply(scenario, step.event);
            }
            assert_eq!(
                replay.observation(scenario),
                step.observation,
                "custody-service mismatch at line {} (scenario {}, event {:?})",
                step.line,
                scenario.id,
                step.event,
            );
        }
    });
    assert!(counts.traces > 1 && counts.transitions > 0);
    println!(
        "Replayed {} TLC traces and {} custody-service transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
