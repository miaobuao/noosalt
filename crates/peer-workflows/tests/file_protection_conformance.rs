#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;

use peer_workflows::{
    CustodyReplicaCheck, CustodyReplicaCheckStep, CustodyReplicaPhase, FileContentRef,
    FileProtectionPhase, FileWriteIntent, RecoveryTargetPhase, RecoveryTargetSpec, ResourceSession,
    ValidatedFileRecoveryClosure,
};
use protocol_crypto::{
    CustodianSigner, CustodianSigningKey, DeviceSigner, DeviceSigningKey, DomainIndexKey,
    HpkeReceivingKey, sign_custodian_receipt, sign_device_custody_receipt,
};
use protocol_types::cipher::CipherObjectV1;
use protocol_types::recovery::{
    CustodyActor, CustodyDurability, CustodyReceiptClaimV1, EncryptedRecoveryBundleV1,
    SignedCustodyReceiptV1,
};
use protocol_types::{
    BackupId, CanonicalSet, EndpointId, FactId, FileVersionId, LocalStoreId, ObjectId, OperationId,
    RecoveryTargetId, RetentionRootId, UserControlId,
};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::objects::{ManifestNode, ManifestPosition, seal_chunk, seal_manifest};
use replica_kernel::retention::ProtectionReason;
use replica_kernel::{Caller, ControlRecord, ControlTransition, FileReadRequest, Subject};

mod support;
#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;

use support::imports::index;
use support::objects::CountObjects;
use support::*;

const TARGET_ID: RecoveryTargetId = RecoveryTargetId::from_bytes([0x51; 32]);
const BACKUP: BackupId = BackupId::from_bytes([0x52; 32]);
const OPERATION: OperationId = OperationId::from_bytes([0x53; 32]);
const REMOTE_STORE_0: LocalStoreId = LocalStoreId::from_bytes([0x61; 32]);
const REMOTE_STORE_1: LocalStoreId = LocalStoreId::from_bytes([0x62; 32]);

struct Scenario {
    id: usize,
    repository: TestRepository,
    fact_id: FactId,
    version: FileVersionId,
    body_objects: CanonicalSet<ObjectId>,
    remote_objects: BTreeMap<ObjectId, CipherObjectV1>,
    corrupt_object: CipherObjectV1,
    closure: ValidatedFileRecoveryClosure,
    valid_spec: RecoveryTargetSpec,
    invalid_spec: RecoveryTargetSpec,
    peer_retirement: Option<ControlRecord<DeviceChanges>>,
}

struct Fixtures {
    actor: Actor,
    peer_key: DeviceSigningKey,
    custodian_key: CustodianSigningKey,
    key: DomainIndexKey,
    scenarios: Vec<Scenario>,
}

impl Fixtures {
    fn new() -> Self {
        let actor = Actor::new(10);
        let mut key_entropy = Entropy(0x20);
        let peer_key = DeviceSigningKey::generate(&mut key_entropy).unwrap();
        let peer_receiving = HpkeReceivingKey::generate(&mut key_entropy).unwrap();
        let custodian_key = CustodianSigningKey::generate(&mut key_entropy).unwrap();
        let key = index();
        let peer_subject = Subject {
            user: actor.subject.user,
            device: peer_key.device_id(),
        };

        let mut scenarios = Vec::with_capacity(3);
        for scenario_id in 0..3 {
            let repository = TestRepository::default();
            let (mut session, manager) = setup_repository(repository.clone(), &[&actor], 0xf0);
            let mut entropy = Entropy(0x40 + u8::try_from(scenario_id).unwrap() * 0x10);

            let peer_retirement = if scenario_id == 1 {
                let registration = DeviceRegistration::sign(
                    actor.subject.user,
                    EndpointId::from_bytes([0x33; 32]),
                    peer_receiving.public_key(),
                    &peer_key,
                )
                .unwrap();
                let enroll = user_record(
                    &actor,
                    actor.genesis.id(),
                    DeviceChanges {
                        enroll: vec![registration],
                        retire: CanonicalSet::new(vec![]),
                        next_manager: None,
                    },
                    1,
                );
                let enrolled_id = UserControlId::from_object_id(enroll.object_id());
                session
                    .apply_control(
                        ControlTransition::ObserveUser(Box::new(enroll)),
                        &mut entropy,
                    )
                    .unwrap();
                Some(user_record(
                    &actor,
                    enrolled_id,
                    DeviceChanges {
                        enroll: vec![],
                        retire: CanonicalSet::new(vec![peer_key.device_id()]),
                        next_manager: None,
                    },
                    2,
                ))
            } else {
                None
            };
            make_ready(&mut session, &actor, &manager, vec![]);

            let mut objects = CountObjects::default();
            let mut remote_objects = BTreeMap::new();
            let node = if scenario_id == 1 {
                let chunk = seal_chunk(&key, b"replica-checked-payload", &mut entropy).unwrap();
                session
                    .cache_object(&mut objects, &chunk.object, &mut entropy)
                    .unwrap();
                remote_objects.insert(chunk.object.id(), chunk.object);
                ManifestNode::Leaf(vec![chunk.descriptor])
            } else {
                ManifestNode::EmptyRoot
            };
            let root = seal_manifest(DOMAIN, &node, ManifestPosition::Root, &mut entropy).unwrap();
            session
                .cache_object(&mut objects, &root.object, &mut entropy)
                .unwrap();
            remote_objects.insert(root.object.id(), root.object);
            let content = FileContentRef::new(root.descriptor).unwrap();

            let caller = actor.caller(session.kernel().unwrap());
            session
                .cache_current_domain_index_key(&caller, DOMAIN, &actor.receiving, &mut entropy)
                .unwrap();
            let mut service = service();
            service
                .submit(
                    &mut session,
                    &caller,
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
            service
                .prepare(&mut session, &caller, OPERATION, &mut entropy)
                .unwrap();
            let prepared = service
                .prepare_admission(
                    &mut session,
                    &caller,
                    OPERATION,
                    &actor.device,
                    &mut Entropy(0x91),
                )
                .unwrap();
            let fact_id = prepared.fact().id();
            let version = FileVersionId::from_fact_id(fact_id);
            let mut commit_check = service
                .begin_file_commit(
                    &mut session,
                    &mut objects,
                    &caller,
                    OPERATION,
                    prepared,
                    &key,
                )
                .unwrap();
            while service
                .advance_file_commit(&session, &objects, &caller, &mut commit_check)
                .unwrap()
                .is_some()
            {}
            service
                .commit_validated_file(
                    &mut session,
                    &mut objects,
                    &caller,
                    commit_check,
                    &mut entropy,
                )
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
            let body_objects = closure.content().body().objects().clone();

            let valid_spec = if scenario_id == 1 {
                RecoveryTargetSpec {
                    actor: CustodyActor::PeerDevice(peer_subject),
                    durability: CustodyDurability::IndependentDurable,
                }
            } else {
                RecoveryTargetSpec {
                    actor: CustodyActor::Custodian(custodian_key.custodian_id()),
                    durability: CustodyDurability::IndependentDurable,
                }
            };
            let invalid_spec = if scenario_id == 1 {
                RecoveryTargetSpec {
                    actor: CustodyActor::PeerDevice(actor.subject),
                    durability: CustodyDurability::IndependentDurable,
                }
            } else {
                RecoveryTargetSpec {
                    actor: CustodyActor::Custodian(custodian_key.custodian_id()),
                    durability: CustodyDurability::SameDeviceOrDisk,
                }
            };

            if scenario_id >= 1 {
                session
                    .approve_recovery_target(&caller, TARGET_ID, valid_spec, &mut entropy)
                    .unwrap();
            }
            if scenario_id == 2 {
                session
                    .prepare_file_protection(&caller, BACKUP, &closure, &mut entropy)
                    .unwrap();
            }

            let corrupt_object = seal_chunk(&key, b"unexpected-foreign-ciphertext", &mut entropy)
                .unwrap()
                .object;

            scenarios.push(Scenario {
                id: scenario_id,
                repository,
                fact_id,
                version,
                body_objects,
                remote_objects,
                corrupt_object,
                closure,
                valid_spec,
                invalid_spec,
                peer_retirement,
            });
        }

        Self {
            actor,
            peer_key,
            custodian_key,
            key,
            scenarios,
        }
    }

    fn sign_receipt(
        &self,
        scenario: &Scenario,
        bundle_object: ObjectId,
        mode: i64,
    ) -> SignedCustodyReceiptV1 {
        let (custodian_store, durability) = match mode {
            0 => (REMOTE_STORE_0, CustodyDurability::IndependentDurable),
            1 => (REMOTE_STORE_1, CustodyDurability::IndependentDurable),
            2 => (STORE, CustodyDurability::SameDeviceOrDisk),
            _ => panic!("unknown receipt mode {mode}"),
        };
        let claim = CustodyReceiptClaimV1 {
            profile: PROFILE,
            destination: TARGET_ID,
            actor: scenario.valid_spec.actor,
            custodian_store,
            owner: self.actor.subject.user,
            target: target(),
            version: scenario.version,
            backup: BACKUP,
            bundle_object,
            body_objects: scenario.body_objects.clone(),
            durability,
        };
        if scenario.id == 1 {
            sign_device_custody_receipt(claim, &self.peer_key).unwrap()
        } else {
            sign_custodian_receipt(claim, &self.custodian_key).unwrap()
        }
    }
}

struct Replay<'a> {
    session: ResourceSession<TestRepository>,
    repository: TestRepository,
    local_objects: CountObjects,
    caller: Caller,
    check: Option<CustodyReplicaCheck<'a>>,
    check_pos: i64,
    local_reads: i64,
    result: i64,
}

impl<'a> Replay<'a> {
    fn new(fixtures: &'a Fixtures, scenario: &Scenario) -> Self {
        let repository = TestRepository::default();
        *repository.records.borrow_mut() = scenario.repository.records.borrow().clone();
        let session =
            ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0xa0))
                .unwrap();
        let caller = fixtures.actor.caller(session.kernel().unwrap());
        Self {
            session,
            repository,
            local_objects: CountObjects::default(),
            caller,
            check: None,
            check_pos: 0,
            local_reads: 0,
            result: -1,
        }
    }

    fn tampered_bundle(bundle: &EncryptedRecoveryBundleV1) -> EncryptedRecoveryBundleV1 {
        let mut tampered = bundle.clone();
        tampered.ciphertext[0] ^= 0xff;
        tampered
    }

    fn apply(&mut self, fixtures: &'a Fixtures, scenario: &Scenario, event: [i64; 4]) {
        let [action, mode, extra, reserved] = event;
        assert_eq!((extra, reserved), (0, 0));
        let before_reads = self.local_objects.reads.get();
        let mut entropy = Entropy(0xb0 + u8::try_from(action).unwrap());

        match action {
            // Approve(mode)
            1 => {
                let spec = if mode == 0 {
                    scenario.valid_spec
                } else {
                    scenario.invalid_spec
                };
                let outcome = self.session.approve_recovery_target(
                    &self.caller,
                    TARGET_ID,
                    spec,
                    &mut entropy,
                );
                self.result = i64::from(outcome.is_ok());
            }
            // Revoke
            2 => {
                let outcome =
                    self.session
                        .revoke_recovery_target(&self.caller, TARGET_ID, &mut entropy);
                self.result = i64::from(outcome.is_ok());
            }
            // Retire
            3 => {
                let retirement = scenario.peer_retirement.as_ref().unwrap().clone();
                self.session
                    .apply_control(
                        ControlTransition::ObserveUser(Box::new(retirement)),
                        &mut entropy,
                    )
                    .unwrap();
                self.caller = fixtures.actor.caller(self.session.kernel().unwrap());
                self.result = 1;
            }
            // Prepare
            4 => {
                let outcome = self.session.prepare_file_protection(
                    &self.caller,
                    BACKUP,
                    &scenario.closure,
                    &mut entropy,
                );
                self.result = i64::from(outcome.is_ok());
            }
            // Receipt(mode)
            5 => {
                let bundle_object = self
                    .session
                    .file_protection_status(&self.caller, target(), scenario.version)
                    .unwrap()
                    .bundle_object
                    .unwrap_or_else(|| ObjectId::from_bytes([0xee; 32]));
                let receipt = fixtures.sign_receipt(scenario, bundle_object, mode);
                let outcome =
                    self.session
                        .record_custody_receipt(&self.caller, receipt, &mut entropy);
                self.result = i64::from(outcome.is_ok());
            }
            // Begin
            6 => {
                let outcome = self.session.begin_custody_replica_check(
                    &self.caller,
                    TARGET_ID,
                    FileReadRequest {
                        target: target(),
                        version: scenario.fact_id,
                        proofs: &[],
                    },
                    &fixtures.key,
                );
                if let Ok(check) = outcome {
                    self.check = Some(check);
                    self.check_pos = 0;
                    self.result = 1;
                } else {
                    self.result = 0;
                }
            }
            // Step(mode)
            7 => {
                let check = self.check.as_mut().unwrap();
                let step = self.session.next_custody_replica_step(&self.caller, check);
                match step {
                    Err(_) => {
                        self.result = 0;
                    }
                    Ok(CustodyReplicaCheckStep::NeedBundle(expected_id)) => {
                        let stored = self
                            .session
                            .read_file_protection_bundle(&self.caller, target(), scenario.version)
                            .unwrap();
                        assert_eq!(stored.id(), expected_id);
                        let candidate = if mode == 0 {
                            stored
                        } else {
                            Self::tampered_bundle(&stored)
                        };
                        let outcome = self.session.supply_custody_replica_bundle(
                            &self.caller,
                            check,
                            &candidate,
                        );
                        if outcome.is_ok() {
                            self.check_pos += 1;
                            self.result = 1;
                        } else {
                            self.result = 0;
                        }
                    }
                    Ok(CustodyReplicaCheckStep::NeedBodyObject(expected_id)) => {
                        let candidate = if mode == 0 {
                            scenario.remote_objects.get(&expected_id).unwrap()
                        } else {
                            &scenario.corrupt_object
                        };
                        let outcome = self.session.supply_custody_replica_object(
                            &self.caller,
                            check,
                            candidate,
                        );
                        if outcome.is_ok() {
                            self.check_pos += 1;
                            self.result = 1;
                        } else {
                            self.result = 0;
                        }
                    }
                    Ok(CustodyReplicaCheckStep::Complete) => {
                        if mode == 0 {
                            self.result = 1;
                        } else {
                            let outcome = self.session.supply_custody_replica_object(
                                &self.caller,
                                check,
                                &scenario.corrupt_object,
                            );
                            assert!(outcome.is_err());
                            self.result = 0;
                        }
                    }
                }
            }
            // Finish
            8 => {
                let check = self.check.take().unwrap();
                self.check_pos = 0;
                let outcome =
                    self.session
                        .finish_custody_replica_check(&self.caller, check, &mut entropy);
                self.result = i64::from(outcome.is_ok());
            }
            // Drop
            9 => {
                drop(self.check.take().unwrap());
                self.check_pos = 0;
                self.result = 1;
            }
            // Fail
            10 => {
                let outcome = self.session.report_custody_check_failure(
                    &self.caller,
                    target(),
                    scenario.version,
                    TARGET_ID,
                    &mut entropy,
                );
                self.result = i64::from(outcome.is_ok());
            }
            // Recover (cold session reopen)
            11 => {
                drop(self.check.take());
                self.check_pos = 0;
                self.session = ResourceSession::open(
                    self.repository.clone(),
                    STORE,
                    store_key(),
                    &mut entropy,
                )
                .unwrap();
                self.caller = fixtures.actor.caller(self.session.kernel().unwrap());
                self.result = 1;
            }
            _ => panic!("unknown file-protection action {action}"),
        }

        self.local_reads = i64::try_from(self.local_objects.reads.get() - before_reads).unwrap();
        assert_eq!(self.local_reads, 0, "unexpected local object read");
        assert_eq!(self.local_objects.inner.publications.get(), 0);
        assert_eq!(self.local_objects.inner.removals.get(), 0);
    }

    fn observation(&mut self, fixtures: &Fixtures, scenario: &Scenario) -> [i64; 10] {
        let (approval, target_active) =
            match self.session.recovery_target_status(&self.caller, TARGET_ID) {
                Err(_) => (0, 0),
                Ok(status) => {
                    let code = match status.phase {
                        RecoveryTargetPhase::Approved => 1,
                        RecoveryTargetPhase::Revoked => 2,
                    };
                    (code, i64::from(status.active))
                }
            };

        let status = self
            .session
            .file_protection_status(&self.caller, target(), scenario.version)
            .unwrap();
        let phase = match status.phase {
            FileProtectionPhase::LocalOnly => 0,
            FileProtectionPhase::Protecting => 1,
            FileProtectionPhase::ExtraReplicaVerified => 2,
            FileProtectionPhase::NeedsAttention => 3,
        };

        let (replica, store_gen) = match status.replicas.as_slice() {
            [] => (0, 0),
            [entry] => {
                let replica_code = match entry.phase {
                    CustodyReplicaPhase::ReceiptRecorded => 1,
                    CustodyReplicaPhase::ReplicaVerified => 2,
                    CustodyReplicaPhase::CheckFailed => 3,
                };
                let store_code = if entry.custodian_store == REMOTE_STORE_0 {
                    0
                } else if entry.custodian_store == REMOTE_STORE_1 {
                    1
                } else {
                    panic!("unexpected custodian store in replica status");
                };
                (replica_code, store_code)
            }
            _ => panic!("expected at most one replica entry in bounded model"),
        };

        // Verify local original and recovery bundle retention roots are never collectible.
        let plan = self
            .session
            .plan_collection(&scenario.body_objects)
            .unwrap();
        assert_eq!(
            plan.objects().len(),
            0,
            "local original or recovery bundle object became collectible"
        );
        let retention = self.session.retention().unwrap();
        for id in scenario.body_objects.as_slice() {
            assert!(retention.is_protected(*id));
        }
        let bundle_root_id =
            RetentionRootId::for_recovery_bundle(fixtures.actor.subject.user, BACKUP);
        let has_bundle_root = match retention.protection_root(bundle_root_id) {
            Some(root) => {
                assert_eq!(root.reason, ProtectionReason::RecoveryMaterial);
                assert_eq!(root.objects, scenario.body_objects);
                true
            }
            None => false,
        };
        let protected_mask = 1 + if has_bundle_root { 2 } else { 0 };

        [
            approval,
            target_active,
            phase,
            replica,
            store_gen,
            i64::from(self.check.is_some()),
            self.check_pos,
            protected_mask,
            self.local_reads,
            self.result,
        ]
    }
}

#[test]
#[ignore = "requires TLC workflow graph; run node verification/file-protection/check.mjs through mise"]
fn replays_tlc_file_protection_graph() {
    let path =
        std::env::var_os("NOOSALT_FILE_PROTECTION_TRACES").expect("missing file-protection graph");
    let counts = trace_replay::replay::<_, 10>(path, Fixtures::new, |fixtures, trace| {
        let scenario = &fixtures.scenarios[usize::try_from(trace[0].event[1]).unwrap()];
        let mut replay = Replay::new(fixtures, scenario);
        for (index, step) in trace.iter().enumerate() {
            if index > 0 {
                replay.apply(fixtures, scenario, step.event);
            }
            assert_eq!(
                replay.observation(fixtures, scenario),
                step.observation,
                "file-protection mismatch at line {} (scenario {}, event {:?})",
                step.line,
                scenario.id,
                step.event,
            );
        }
    });
    assert!(counts.traces > 1 && counts.transitions > 0);
    println!(
        "Replayed {} TLC traces and {} file-protection transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
