use std::cell::Cell;
use std::rc::Rc;

use identity_root::RecoveryPhrase;
use peer_workflows::{
    CustodyReplicaCheckStep, CustodyReplicaPhase, FileContentRef, FileProtectionPhase,
    FileWriteIntent, IntentError, RecoveryBundleReadStep, RecoveryTargetPhase, RecoveryTargetSpec,
    ResourceSession, ValidatedFileRecoveryClosure, open_file_recovery_bundle_with_phrase,
};
use protocol_crypto::{
    CryptoError, CustodianSigner, CustodianSigningKey, DeviceSigner, DeviceSigningKey,
    DomainIndexKey, EntropySource, EntropyUnavailable, HpkeReceivingKey, sign_custodian_receipt,
    sign_device_custody_receipt,
};
use protocol_types::codec::WireValue;
use protocol_types::recovery::{
    CustodyActor, CustodyDurability, CustodyReceiptClaimV1, EncryptedRecoveryBundleV1,
    RecoveryEnvelopeContextV1,
};
use protocol_types::{
    BackupId, CanonicalSet, CustodianId, EndpointId, FactId, FileVersionId, LocalStoreId, ObjectId,
    OperationId, RecoveryTargetId, RetentionRootId, UserControlId,
};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::objects::{ManifestNode, ManifestPosition, seal_chunk, seal_manifest};
use replica_kernel::repository::{ObjectRepository, Repository, RepositoryError};
use replica_kernel::retention::ProtectionReason;
use replica_kernel::{ControlTransition, FileReadRequest, RuleError, Subject};

use crate::support;
use support::imports::index;
use support::objects::{CountObjects, TestObjects};
use support::*;

const TARGET_A: RecoveryTargetId = RecoveryTargetId::from_bytes([0x61; 32]);
const TARGET_B: RecoveryTargetId = RecoveryTargetId::from_bytes([0x62; 32]);
const BACKUP_A: BackupId = BackupId::from_bytes([0x71; 32]);
const BACKUP_B: BackupId = BackupId::from_bytes([0x72; 32]);
const CUSTODIAN_STORE_A: LocalStoreId = LocalStoreId::from_bytes([0x81; 32]);
const PEER_STORE_B: LocalStoreId = LocalStoreId::from_bytes([0x82; 32]);

struct FailAfterDraws {
    remaining: usize,
    inner: Entropy,
}

impl EntropySource for FailAfterDraws {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        if self.remaining == 0 {
            return Err(EntropyUnavailable);
        }
        self.remaining -= 1;
        self.inner.fill_256_bits(output)
    }
}

fn commit_and_check_closure(
    session: &mut ResourceSession<impl Repository>,
    objects: &mut impl ObjectRepository,
    actor: &Actor,
    key: &DomainIndexKey,
    chunks: &[&[u8]],
    operation: OperationId,
    entropy: &mut Entropy,
) -> (FactId, FileVersionId, ValidatedFileRecoveryClosure) {
    let node = if chunks.is_empty() {
        ManifestNode::EmptyRoot
    } else {
        let mut descriptors = Vec::with_capacity(chunks.len());
        for part in chunks {
            let sealed = seal_chunk(key, part, entropy).unwrap();
            session
                .cache_object(objects, &sealed.object, entropy)
                .unwrap();
            descriptors.push(sealed.descriptor);
        }
        ManifestNode::Leaf(descriptors)
    };
    let root = seal_manifest(DOMAIN, &node, ManifestPosition::Root, entropy).unwrap();
    session
        .cache_object(objects, &root.object, entropy)
        .unwrap();
    let content = FileContentRef::new(root.descriptor).unwrap();

    let caller = actor.caller(session.kernel().unwrap());
    session
        .cache_current_domain_index_key(&caller, DOMAIN, &actor.receiving, entropy)
        .unwrap();
    let mut service = service();
    service
        .submit(
            session,
            &caller,
            operation,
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
        .prepare(session, &caller, operation, entropy)
        .unwrap();
    let prepared = service
        .prepare_admission(session, &caller, operation, &actor.device, entropy)
        .unwrap();
    let fact_id = prepared.fact().id();
    let version = FileVersionId::from_fact_id(fact_id);
    let mut validation = service
        .begin_file_commit(session, objects, &caller, operation, prepared, key)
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
    let closure = session
        .finish_file_recovery_closure_check(objects, &caller, check)
        .unwrap();
    (fact_id, version, closure)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn target_approval_rejects_non_durable_self_retired_unknown_and_weak_keys() {
    let alice = Actor::new(10);
    let bob = Actor::new(20);
    let mut entropy = Entropy(0x30);
    let peer_key = DeviceSigningKey::generate(&mut entropy).unwrap();
    let peer_receiving = HpkeReceivingKey::generate(&mut entropy).unwrap();
    let retired_key = DeviceSigningKey::generate(&mut entropy).unwrap();
    let retired_receiving = HpkeReceivingKey::generate(&mut entropy).unwrap();
    let unlinked_key = DeviceSigningKey::generate(&mut entropy).unwrap();
    let custodian = CustodianSigningKey::generate(&mut entropy).unwrap();

    let (mut session, manager) = setup_repository(TestRepository::default(), &[&alice, &bob], 0xf0);
    let enroll = user_record(
        &alice,
        alice.genesis.id(),
        DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    alice.subject.user,
                    EndpointId::from_bytes([0x31; 32]),
                    peer_receiving.public_key(),
                    &peer_key,
                )
                .unwrap(),
                DeviceRegistration::sign(
                    alice.subject.user,
                    EndpointId::from_bytes([0x32; 32]),
                    retired_receiving.public_key(),
                    &retired_key,
                )
                .unwrap(),
            ],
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
    let retire = user_record(
        &alice,
        enrolled_id,
        DeviceChanges {
            enroll: vec![],
            retire: CanonicalSet::new(vec![retired_key.device_id()]),
            next_manager: None,
        },
        2,
    );
    session
        .apply_control(
            ControlTransition::ObserveUser(Box::new(retire)),
            &mut entropy,
        )
        .unwrap();
    make_ready(&mut session, &alice, &manager, vec![]);

    let mut objects = CountObjects::default();
    let key = index();
    let (_, _, closure) = commit_and_check_closure(
        &mut session,
        &mut objects,
        &alice,
        &key,
        &[b"needs-approved-target"],
        OperationId::from_bytes([0x41; 32]),
        &mut entropy,
    );
    let caller = alice.caller(session.kernel().unwrap());

    assert!(matches!(
        session.prepare_file_protection(&caller, BACKUP_A, &closure, &mut entropy),
        Err(IntentError::NoApprovedRecoveryTarget)
    ));

    for durability in [
        CustodyDurability::SameDeviceOrDisk,
        CustodyDurability::EphemeralBrowserOrigin,
    ] {
        assert!(matches!(
            session.approve_recovery_target(
                &caller,
                TARGET_A,
                RecoveryTargetSpec {
                    actor: CustodyActor::Custodian(custodian.custodian_id()),
                    durability,
                },
                &mut entropy,
            ),
            Err(IntentError::InvalidRecoveryTarget)
        ));
    }

    assert!(matches!(
        session.approve_recovery_target(
            &caller,
            TARGET_A,
            RecoveryTargetSpec {
                actor: CustodyActor::PeerDevice(alice.subject),
                durability: CustodyDurability::IndependentDurable,
            },
            &mut entropy,
        ),
        Err(IntentError::InvalidRecoveryTarget)
    ));

    assert!(matches!(
        session.approve_recovery_target(
            &caller,
            TARGET_A,
            RecoveryTargetSpec {
                actor: CustodyActor::PeerDevice(bob.subject),
                durability: CustodyDurability::IndependentDurable,
            },
            &mut entropy,
        ),
        Err(IntentError::Rule(RuleError::WrongSubject))
    ));

    assert!(matches!(
        session.approve_recovery_target(
            &caller,
            TARGET_A,
            RecoveryTargetSpec {
                actor: CustodyActor::PeerDevice(Subject {
                    user: alice.subject.user,
                    device: unlinked_key.device_id(),
                }),
                durability: CustodyDurability::IndependentDurable,
            },
            &mut entropy,
        ),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    ));

    assert!(matches!(
        session.approve_recovery_target(
            &caller,
            TARGET_A,
            RecoveryTargetSpec {
                actor: CustodyActor::PeerDevice(Subject {
                    user: alice.subject.user,
                    device: retired_key.device_id(),
                }),
                durability: CustodyDurability::IndependentDurable,
            },
            &mut entropy,
        ),
        Err(IntentError::Rule(RuleError::DeviceRetired))
    ));

    let mut low_order = [0u8; 32];
    low_order[0] = 1;
    assert!(matches!(
        session.approve_recovery_target(
            &caller,
            TARGET_A,
            RecoveryTargetSpec {
                actor: CustodyActor::Custodian(CustodianId::from_bytes(low_order)),
                durability: CustodyDurability::IndependentDurable,
            },
            &mut entropy,
        ),
        Err(IntentError::Crypto(CryptoError::InvalidVerificationKey))
    ));

    let valid_peer = RecoveryTargetSpec {
        actor: CustodyActor::PeerDevice(Subject {
            user: alice.subject.user,
            device: peer_key.device_id(),
        }),
        durability: CustodyDurability::IndependentDurable,
    };
    let approved = session
        .approve_recovery_target(&caller, TARGET_A, valid_peer, &mut entropy)
        .unwrap();
    assert_eq!(approved.phase, RecoveryTargetPhase::Approved);
    assert!(approved.active);
    assert_eq!(
        session
            .approve_recovery_target(&caller, TARGET_A, valid_peer, &mut entropy)
            .unwrap(),
        approved
    );

    let other_spec = RecoveryTargetSpec {
        actor: CustodyActor::Custodian(custodian.custodian_id()),
        durability: CustodyDurability::IndependentDurable,
    };
    assert!(matches!(
        session.approve_recovery_target(&caller, TARGET_A, other_spec, &mut entropy),
        Err(IntentError::RecoveryTargetConflict)
    ));

    let revoked = session
        .revoke_recovery_target(&caller, TARGET_A, &mut entropy)
        .unwrap();
    assert_eq!(revoked.phase, RecoveryTargetPhase::Revoked);
    assert!(!revoked.active);
    assert_eq!(
        session
            .revoke_recovery_target(&caller, TARGET_A, &mut entropy)
            .unwrap(),
        revoked
    );
    assert!(matches!(
        session.approve_recovery_target(&caller, TARGET_A, valid_peer, &mut entropy),
        Err(IntentError::RecoveryTargetConflict)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn multi_target_resilience_and_stale_handle_invalidation_across_lifecycle() {
    let alice = Actor::new(11);
    let bob = Actor::new(21);
    let mut entropy = Entropy(0x40);
    let peer_key = DeviceSigningKey::generate(&mut entropy).unwrap();
    let peer_receiving = HpkeReceivingKey::generate(&mut entropy).unwrap();
    let custodian = CustodianSigningKey::generate(&mut entropy).unwrap();
    let peer_subject = Subject {
        user: alice.subject.user,
        device: peer_key.device_id(),
    };

    let (mut session, manager) = setup_repository(TestRepository::default(), &[&alice, &bob], 0xf0);
    let enroll = user_record(
        &alice,
        alice.genesis.id(),
        DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    alice.subject.user,
                    EndpointId::from_bytes([0x41; 32]),
                    peer_receiving.public_key(),
                    &peer_key,
                )
                .unwrap(),
            ],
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
    make_ready(&mut session, &alice, &manager, vec![]);

    let mut local_objects = CountObjects::default();
    let key = index();
    let (fact_id, version, closure) = commit_and_check_closure(
        &mut session,
        &mut local_objects,
        &alice,
        &key,
        &[b"part-one-", b"part-two"],
        OperationId::from_bytes([0x42; 32]),
        &mut entropy,
    );
    let remote_snapshot = local_objects.inner.bytes.borrow().clone();
    let caller = alice.caller(session.kernel().unwrap());

    assert_eq!(
        session
            .file_protection_status(&caller, target(), version)
            .unwrap()
            .phase,
        FileProtectionPhase::LocalOnly
    );

    let spec_a = RecoveryTargetSpec {
        actor: CustodyActor::Custodian(custodian.custodian_id()),
        durability: CustodyDurability::IndependentDurable,
    };
    let spec_b = RecoveryTargetSpec {
        actor: CustodyActor::PeerDevice(peer_subject),
        durability: CustodyDurability::IndependentDurable,
    };
    session
        .approve_recovery_target(&caller, TARGET_A, spec_a, &mut entropy)
        .unwrap();
    session
        .approve_recovery_target(&caller, TARGET_B, spec_b, &mut entropy)
        .unwrap();
    assert_eq!(session.recovery_targets(&caller).unwrap().len(), 2);

    let reads_before_prepare = local_objects.reads.get();
    let status = session
        .prepare_file_protection(&caller, BACKUP_A, &closure, &mut entropy)
        .unwrap();
    assert_eq!(local_objects.reads.get(), reads_before_prepare);
    assert_eq!(status.phase, FileProtectionPhase::Protecting);
    let bundle = session
        .read_file_protection_bundle(&caller, target(), version)
        .unwrap();
    assert_eq!(status.bundle_object, Some(bundle.id()));
    assert_eq!(session.pending_file_protections(&caller).unwrap().len(), 1);

    // Idempotent retry returns the exact same bundle without re-encrypting.
    let retry_status = session
        .prepare_file_protection(&caller, BACKUP_A, &closure, &mut Entropy(0xee))
        .unwrap();
    assert_eq!(retry_status, status);
    assert_eq!(
        session
            .read_file_protection_bundle(&caller, target(), version)
            .unwrap(),
        bundle
    );
    assert!(matches!(
        session.prepare_file_protection(&caller, BACKUP_B, &closure, &mut entropy),
        Err(IntentError::FileProtectionConflict)
    ));

    let base_claim = CustodyReceiptClaimV1 {
        profile: PROFILE,
        destination: TARGET_A,
        actor: spec_a.actor,
        custodian_store: CUSTODIAN_STORE_A,
        owner: alice.subject.user,
        target: target(),
        version,
        backup: BACKUP_A,
        bundle_object: bundle.id(),
        body_objects: closure.content().body().objects().clone(),
        durability: CustodyDurability::IndependentDurable,
    };

    // Forged / mismatched receipts are rejected before mutating state.
    let mut wrong_owner = base_claim.clone();
    wrong_owner.owner = bob.subject.user;
    let wrong_owner_receipt = sign_custodian_receipt(wrong_owner, &custodian).unwrap();
    assert!(matches!(
        session.record_custody_receipt(&caller, wrong_owner_receipt, &mut entropy),
        Err(IntentError::Rule(RuleError::WrongSubject))
    ));

    let mut same_store = base_claim.clone();
    same_store.custodian_store = STORE;
    let same_store_receipt = sign_custodian_receipt(same_store, &custodian).unwrap();
    assert!(matches!(
        session.record_custody_receipt(&caller, same_store_receipt, &mut entropy),
        Err(IntentError::InvalidCustodyReceipt)
    ));

    let mut actor_mismatch = base_claim.clone();
    actor_mismatch.destination = TARGET_B;
    let actor_mismatch_receipt = sign_custodian_receipt(actor_mismatch, &custodian).unwrap();
    assert!(matches!(
        session.record_custody_receipt(&caller, actor_mismatch_receipt, &mut entropy),
        Err(IntentError::InvalidCustodyReceipt)
    ));

    let mut wrong_bundle = base_claim.clone();
    wrong_bundle.bundle_object = ObjectId::from_bytes([0xfe; 32]);
    let wrong_bundle_receipt = sign_custodian_receipt(wrong_bundle, &custodian).unwrap();
    assert!(matches!(
        session.record_custody_receipt(&caller, wrong_bundle_receipt, &mut entropy),
        Err(IntentError::InvalidCustodyReceipt)
    ));

    // Recording valid receipts on both destinations still keeps the version in Protecting!
    let receipt_a = sign_custodian_receipt(base_claim.clone(), &custodian).unwrap();
    let receipt_b = sign_device_custody_receipt(
        CustodyReceiptClaimV1 {
            destination: TARGET_B,
            actor: spec_b.actor,
            custodian_store: PEER_STORE_B,
            ..base_claim.clone()
        },
        &peer_key,
    )
    .unwrap();
    let after_a = session
        .record_custody_receipt(&caller, receipt_a.clone(), &mut entropy)
        .unwrap();
    assert_eq!(after_a.phase, FileProtectionPhase::Protecting);
    let after_b = session
        .record_custody_receipt(&caller, receipt_b, &mut entropy)
        .unwrap();
    assert_eq!(after_b.phase, FileProtectionPhase::Protecting);
    assert_eq!(after_b.replicas.len(), 2);

    // Run online replica checks on both TARGET_A and TARGET_B with zero local ObjectRepository reads.
    let reads_before_checks = local_objects.reads.get();
    for destination in [TARGET_A, TARGET_B] {
        let mut check = session
            .begin_custody_replica_check(
                &caller,
                destination,
                FileReadRequest {
                    target: target(),
                    version: fact_id,
                    proofs: &[],
                },
                &key,
            )
            .unwrap();
        loop {
            match session
                .next_custody_replica_step(&caller, &mut check)
                .unwrap()
            {
                CustodyReplicaCheckStep::NeedBundle(id) => {
                    assert_eq!(id, bundle.id());
                    session
                        .supply_custody_replica_bundle(&caller, &mut check, &bundle)
                        .unwrap();
                }
                CustodyReplicaCheckStep::NeedBodyObject(id) => {
                    let obj = remote_snapshot.get(&id).unwrap();
                    session
                        .supply_custody_replica_object(&caller, &mut check, obj)
                        .unwrap();
                }
                CustodyReplicaCheckStep::Complete => break,
            }
        }
        let verified = session
            .finish_custody_replica_check(&caller, check, &mut entropy)
            .unwrap();
        assert_eq!(verified.phase, FileProtectionPhase::ExtraReplicaVerified);
    }
    assert_eq!(local_objects.reads.get(), reads_before_checks);
    assert!(
        session
            .pending_file_protections(&caller)
            .unwrap()
            .is_empty()
    );

    // Failing TARGET_A while TARGET_B remains verified and active keeps ExtraReplicaVerified!
    let partial_fail = session
        .report_custody_check_failure(&caller, target(), version, TARGET_A, &mut entropy)
        .unwrap();
    assert_eq!(
        partial_fail.phase,
        FileProtectionPhase::ExtraReplicaVerified
    );
    assert_eq!(
        partial_fail.replicas[0].phase,
        CustodyReplicaPhase::CheckFailed
    );
    assert_eq!(
        partial_fail.replicas[1].phase,
        CustodyReplicaPhase::ReplicaVerified
    );

    // Retiring TARGET_B's peer device removes the last verified active replica -> NeedsAttention!
    let retire_peer = user_record(
        &alice,
        enrolled_id,
        DeviceChanges {
            enroll: vec![],
            retire: CanonicalSet::new(vec![peer_key.device_id()]),
            next_manager: None,
        },
        2,
    );
    session
        .apply_control(
            ControlTransition::ObserveUser(Box::new(retire_peer)),
            &mut entropy,
        )
        .unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    let degraded = session
        .file_protection_status(&caller, target(), version)
        .unwrap();
    assert_eq!(degraded.phase, FileProtectionPhase::NeedsAttention);
    assert!(!degraded.replicas[1].target_active);
    assert_eq!(session.pending_file_protections(&caller).unwrap().len(), 1);
    assert_eq!(
        session
            .plan_collection(closure.content().body().objects())
            .unwrap()
            .objects()
            .len(),
        0
    );

    // Replaying TARGET_A's receipt cannot clear CheckFailed!
    let after_replay = session
        .record_custody_receipt(&caller, receipt_a, &mut entropy)
        .unwrap();
    assert_eq!(after_replay.phase, FileProtectionPhase::NeedsAttention);
    assert_eq!(
        after_replay.replicas[0].phase,
        CustodyReplicaPhase::CheckFailed
    );

    // Holding a CustodyReplicaCheck across session.recover invalidates the stale handle.
    let mut stale_check = session
        .begin_custody_replica_check(
            &caller,
            TARGET_A,
            FileReadRequest {
                target: target(),
                version: fact_id,
                proofs: &[],
            },
            &key,
        )
        .unwrap();
    session.recover(&mut entropy).unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    assert!(matches!(
        session.next_custody_replica_step(&caller, &mut stale_check),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    drop(stale_check);

    // Completing a fresh online replica check on TARGET_A repairs NeedsAttention -> ExtraReplicaVerified!
    let mut repair_check = session
        .begin_custody_replica_check(
            &caller,
            TARGET_A,
            FileReadRequest {
                target: target(),
                version: fact_id,
                proofs: &[],
            },
            &key,
        )
        .unwrap();
    loop {
        match session
            .next_custody_replica_step(&caller, &mut repair_check)
            .unwrap()
        {
            CustodyReplicaCheckStep::NeedBundle(_) => session
                .supply_custody_replica_bundle(&caller, &mut repair_check, &bundle)
                .unwrap(),
            CustodyReplicaCheckStep::NeedBodyObject(id) => session
                .supply_custody_replica_object(
                    &caller,
                    &mut repair_check,
                    remote_snapshot.get(&id).unwrap(),
                )
                .unwrap(),
            CustodyReplicaCheckStep::Complete => break,
        }
    }
    let repaired = session
        .finish_custody_replica_check(&caller, repair_check, &mut entropy)
        .unwrap();
    assert_eq!(repaired.phase, FileProtectionPhase::ExtraReplicaVerified);
    assert_eq!(
        repaired.replicas[0].phase,
        CustodyReplicaPhase::ReplicaVerified
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn fault_and_entropy_barriers_preserve_exact_sealed_bundle_without_reencryption() {
    let alice = Actor::new(12);
    let mut entropy = Entropy(0x50);
    let custodian = CustodianSigningKey::generate(&mut entropy).unwrap();
    let fault = Rc::new(Cell::new(None));
    let repository = TestRepository::default();
    let (mut session, _) = setup_repository_ready(
        FaultRepository {
            inner: repository.clone(),
            fault: fault.clone(),
        },
        &[&alice],
        0xf0,
    );
    let mut objects = CountObjects::default();
    let key = index();
    let (_, version, closure) = commit_and_check_closure(
        &mut session,
        &mut objects,
        &alice,
        &key,
        &[b"fault-tolerant-bundle"],
        OperationId::from_bytes([0x43; 32]),
        &mut entropy,
    );
    let caller = alice.caller(session.kernel().unwrap());
    session
        .approve_recovery_target(
            &caller,
            TARGET_A,
            RecoveryTargetSpec {
                actor: CustodyActor::Custodian(custodian.custodian_id()),
                durability: CustodyDurability::IndependentDurable,
            },
            &mut entropy,
        )
        .unwrap();

    // Entropy exhaustion leaves zero durable writes and keeps session usable.
    let snapshot = repository.records.borrow().clone();
    for allowed_draws in 0..4 {
        let mut failing_rng = FailAfterDraws {
            remaining: allowed_draws,
            inner: Entropy(0x60),
        };
        assert!(matches!(
            session.prepare_file_protection(&caller, BACKUP_A, &closure, &mut failing_rng),
            Err(IntentError::Crypto(CryptoError::EntropyUnavailable))
        ));
        assert_eq!(*repository.records.borrow(), snapshot);
    }

    // Commit failure before write: cold reopen sees LocalOnly, while in-process recover
    // finishes the exact pending bundle without re-sealing a new recovery envelope.
    fault.set(Some(Fault::BeforeCommit));
    assert!(matches!(
        session.prepare_file_protection(&caller, BACKUP_A, &closure, &mut Entropy(0x70)),
        Err(IntentError::Repository(RepositoryError::Unavailable))
    ));
    assert!(matches!(
        session.file_protection_status(&caller, target(), version),
        Err(IntentError::RecoveryRequired)
    ));
    let cold_before =
        ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0x71)).unwrap();
    let cold_caller = alice.caller(cold_before.kernel().unwrap());
    assert_eq!(
        cold_before
            .file_protection_status(&cold_caller, target(), version)
            .unwrap()
            .phase,
        FileProtectionPhase::LocalOnly
    );

    session.recover(&mut Entropy(0x72)).unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    let before_bundle = session
        .read_file_protection_bundle(&caller, target(), version)
        .unwrap();
    assert_eq!(
        session
            .file_protection_status(&caller, target(), version)
            .unwrap()
            .phase,
        FileProtectionPhase::Protecting
    );

    // OutcomeUnknown after commit on a fresh session reconciles without duplicating or re-encrypting.
    let fault_b = Rc::new(Cell::new(None));
    let repository_b = TestRepository::default();
    let (mut session_b, _) = setup_repository_ready(
        FaultRepository {
            inner: repository_b,
            fault: fault_b.clone(),
        },
        &[&alice],
        0xf0,
    );
    let mut objects_b = CountObjects::default();
    let (_, version_b, closure_b) = commit_and_check_closure(
        &mut session_b,
        &mut objects_b,
        &alice,
        &key,
        &[b"second-fault-tolerant-bundle"],
        OperationId::from_bytes([0x46; 32]),
        &mut entropy,
    );
    let caller_b = alice.caller(session_b.kernel().unwrap());
    session_b
        .approve_recovery_target(
            &caller_b,
            TARGET_A,
            RecoveryTargetSpec {
                actor: CustodyActor::Custodian(custodian.custodian_id()),
                durability: CustodyDurability::IndependentDurable,
            },
            &mut entropy,
        )
        .unwrap();
    fault_b.set(Some(Fault::AfterCommit));
    assert!(matches!(
        session_b.prepare_file_protection(&caller_b, BACKUP_B, &closure_b, &mut Entropy(0x73)),
        Err(IntentError::Repository(RepositoryError::OutcomeUnknown))
    ));
    session_b.recover(&mut entropy).unwrap();
    let caller_b = alice.caller(session_b.kernel().unwrap());
    let recovered_status = session_b
        .file_protection_status(&caller_b, target(), version_b)
        .unwrap();
    assert_eq!(recovered_status.phase, FileProtectionPhase::Protecting);
    let stored_bundle = session_b
        .read_file_protection_bundle(&caller_b, target(), version_b)
        .unwrap();
    assert_ne!(stored_bundle.id(), before_bundle.id());
    assert_eq!(recovered_status.bundle_object, Some(stored_bundle.id()));
    assert_eq!(
        session_b
            .retention()
            .unwrap()
            .protection_root(RetentionRootId::for_recovery_bundle(
                alice.subject.user,
                BACKUP_B
            ))
            .unwrap()
            .reason,
        ProtectionReason::RecoveryMaterial
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn all_devices_lost_cold_disaster_recovery_from_custodian_replica() {
    let alice = Actor::new(13);
    let saved_words = alice.root.expose_words().as_str().to_owned();
    let alice_user = alice.subject.user;
    let mut entropy = Entropy(0x80);
    let custodian = CustodianSigningKey::generate(&mut entropy).unwrap();

    let (mut session, manager) = setup_ready(&[&alice]);
    let mut local_objects = TestObjects::default();
    let key = index();
    let (fact_id, version, closure) = commit_and_check_closure(
        &mut session,
        &mut local_objects,
        &alice,
        &key,
        &[b"alpha-\x00\xff-", b"bravo-charlie"],
        OperationId::from_bytes([0x44; 32]),
        &mut entropy,
    );
    // Rotate the domain secret after the file commit so recovery also spans historical phase material.
    make_ready(&mut session, &alice, &manager, vec![fact_id]);

    let caller = alice.caller(session.kernel().unwrap());
    let spec = RecoveryTargetSpec {
        actor: CustodyActor::Custodian(custodian.custodian_id()),
        durability: CustodyDurability::IndependentDurable,
    };
    session
        .approve_recovery_target(&caller, TARGET_A, spec, &mut entropy)
        .unwrap();
    let prepared = session
        .prepare_file_protection(&caller, BACKUP_A, &closure, &mut entropy)
        .unwrap();
    assert_eq!(prepared.phase, FileProtectionPhase::Protecting);

    // Custodian receives only ciphertext objects + sealed recovery bundle, then signs receipt.
    let custodian_objects = TestObjects::default();
    for id in closure.content().body().objects().as_slice() {
        let object = local_objects.read(*id).unwrap().unwrap();
        custodian_objects.bytes.borrow_mut().insert(*id, object);
    }
    let exported_bundle_bytes = session
        .read_file_protection_bundle(&caller, target(), version)
        .unwrap()
        .to_canonical_bytes();
    let remote_bundle =
        EncryptedRecoveryBundleV1::from_canonical_bytes(&exported_bundle_bytes).unwrap();
    let receipt = sign_custodian_receipt(
        CustodyReceiptClaimV1 {
            profile: PROFILE,
            destination: TARGET_A,
            actor: spec.actor,
            custodian_store: CUSTODIAN_STORE_A,
            owner: alice_user,
            target: target(),
            version,
            backup: BACKUP_A,
            bundle_object: remote_bundle.id(),
            body_objects: closure.content().body().objects().clone(),
            durability: CustodyDurability::IndependentDurable,
        },
        &custodian,
    )
    .unwrap();
    session
        .record_custody_receipt(&caller, receipt, &mut entropy)
        .unwrap();

    let mut check = session
        .begin_custody_replica_check(
            &caller,
            TARGET_A,
            FileReadRequest {
                target: target(),
                version: fact_id,
                proofs: &[],
            },
            &key,
        )
        .unwrap();
    loop {
        match session
            .next_custody_replica_step(&caller, &mut check)
            .unwrap()
        {
            CustodyReplicaCheckStep::NeedBundle(_) => session
                .supply_custody_replica_bundle(&caller, &mut check, &remote_bundle)
                .unwrap(),
            CustodyReplicaCheckStep::NeedBodyObject(id) => session
                .supply_custody_replica_object(
                    &caller,
                    &mut check,
                    &custodian_objects.read(id).unwrap().unwrap(),
                )
                .unwrap(),
            CustodyReplicaCheckStep::Complete => break,
        }
    }
    let verified = session
        .finish_custody_replica_check(&caller, check, &mut entropy)
        .unwrap();
    assert_eq!(verified.phase, FileProtectionPhase::ExtraReplicaVerified);

    // Destroy all local devices, keys, session, and local object storage.
    drop(session);
    drop(local_objects);
    drop(alice);

    // Cold recovery using only the 24-word phrase + remote custodian ciphertext.
    let restored_phrase = RecoveryPhrase::import(&saved_words, "").unwrap();
    let context = RecoveryEnvelopeContextV1 {
        user: alice_user,
        backup: BACKUP_A,
        profile: PROFILE,
    };
    let opened = open_file_recovery_bundle_with_phrase(
        &restored_phrase,
        IDENTITY_PROFILE,
        &context,
        &remote_bundle,
    )
    .unwrap();
    assert_eq!(opened.target(), target());
    assert_eq!(opened.version(), fact_id);

    let mut body_check = opened.open_body_check().unwrap();
    while body_check.step(&custodian_objects).unwrap().is_some() {}
    assert_eq!(body_check.finish().unwrap().version(), fact_id);

    let mut full = opened.open_full_reader().unwrap();
    let mut restored_bytes = Vec::new();
    loop {
        match full.step(&custodian_objects).unwrap() {
            RecoveryBundleReadStep::Manifest => {}
            RecoveryBundleReadStep::Fragment(fragment) => {
                restored_bytes.extend_from_slice(fragment.as_bytes());
            }
            RecoveryBundleReadStep::Complete => break,
        }
    }
    full.finish().unwrap();
    assert_eq!(restored_bytes, b"alpha-\x00\xff-bravo-charlie");

    let mut slice_reader = opened.open_range_reader(6..15).unwrap();
    let mut slice_bytes = Vec::new();
    loop {
        match slice_reader.step(&custodian_objects).unwrap() {
            RecoveryBundleReadStep::Manifest => {}
            RecoveryBundleReadStep::Fragment(fragment) => {
                slice_bytes.extend_from_slice(fragment.as_bytes());
            }
            RecoveryBundleReadStep::Complete => break,
        }
    }
    slice_reader.finish().unwrap();
    assert_eq!(slice_bytes, b"\x00\xff-bravo-");
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn protection_changed_and_custody_task_index_drive_lifecycle() {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll, Wake, Waker};

    use peer_workflows::{CustodyTaskKey, CustodyTaskKind};

    struct FlagWake(AtomicBool);
    impl Wake for FlagWake {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    fn is_ready(fut: &mut Pin<Box<peer_workflows::ProtectionChanged>>) -> bool {
        let flag = Arc::new(FlagWake(AtomicBool::new(false)));
        let waker = Waker::from(flag);
        let mut cx = Context::from_waker(&waker);
        matches!(fut.as_mut().poll(&mut cx), Poll::Ready(()))
    }

    let alice = Actor::new(31);
    let mut entropy = Entropy(0x55);
    let custodian = CustodianSigningKey::generate(&mut entropy).unwrap();
    let (mut session, manager) = setup_ready(&[&alice]);
    let mut objects = TestObjects::default();
    let key = index();
    let (fact_id, version, closure) = commit_and_check_closure(
        &mut session,
        &mut objects,
        &alice,
        &key,
        &[b"autonomous-custody-lifecycle"],
        OperationId::from_bytes([0x61; 32]),
        &mut entropy,
    );
    make_ready(&mut session, &alice, &manager, vec![fact_id]);

    let caller = alice.caller(session.kernel().unwrap());
    let mut changed = Box::pin(session.protection_changed(&caller).unwrap());
    assert!(!is_ready(&mut changed));
    assert!(session.pending_custody_tasks(&caller).unwrap().is_empty());

    // 1. Approving a target wakes subscribers.
    let spec = RecoveryTargetSpec {
        actor: CustodyActor::Custodian(custodian.custodian_id()),
        durability: CustodyDurability::IndependentDurable,
    };
    session
        .approve_recovery_target(&caller, TARGET_A, spec, &mut entropy)
        .unwrap();
    assert!(is_ready(&mut changed));
    changed = Box::pin(session.protection_changed(&caller).unwrap());
    assert!(!is_ready(&mut changed));

    // 2. Preparing protection wakes subscribers and emits UploadAndVerify.
    session
        .prepare_file_protection(&caller, BACKUP_A, &closure, &mut entropy)
        .unwrap();
    assert!(is_ready(&mut changed));
    changed = Box::pin(session.protection_changed(&caller).unwrap());

    let task_key = CustodyTaskKey {
        target: target(),
        version,
        destination: TARGET_A,
    };
    let tasks = session.pending_custody_tasks(&caller).unwrap();
    assert_eq!(tasks.len(), 1);
    assert_eq!(tasks[0].key, task_key);
    assert_eq!(tasks[0].kind, CustodyTaskKind::UploadAndVerify);
    assert_eq!(tasks[0].backup, BACKUP_A);
    assert_eq!(
        session.custody_task_for(&caller, task_key).unwrap(),
        Some(tasks[0])
    );

    // 3. Recording receipt wakes subscribers and transitions task to Verify.
    let bundle = session
        .read_file_protection_bundle(&caller, target(), version)
        .unwrap();
    let receipt = sign_custodian_receipt(
        CustodyReceiptClaimV1 {
            profile: PROFILE,
            destination: TARGET_A,
            actor: spec.actor,
            custodian_store: CUSTODIAN_STORE_A,
            owner: alice.subject.user,
            target: target(),
            version,
            backup: BACKUP_A,
            bundle_object: bundle.id(),
            body_objects: closure.content().body().objects().clone(),
            durability: CustodyDurability::IndependentDurable,
        },
        &custodian,
    )
    .unwrap();
    session
        .record_custody_receipt(&caller, receipt, &mut entropy)
        .unwrap();
    assert!(is_ready(&mut changed));
    changed = Box::pin(session.protection_changed(&caller).unwrap());
    assert_eq!(
        session
            .custody_task_for(&caller, task_key)
            .unwrap()
            .unwrap()
            .kind,
        CustodyTaskKind::Verify
    );

    // 4. Reporting check failure transitions to RepairAndVerify and wakes ONCE;
    //    duplicate check failure does NOT fire a spurious wakeup.
    session
        .report_custody_check_failure(&caller, target(), version, TARGET_A, &mut entropy)
        .unwrap();
    assert!(is_ready(&mut changed));
    changed = Box::pin(session.protection_changed(&caller).unwrap());
    assert_eq!(
        session
            .custody_task_for(&caller, task_key)
            .unwrap()
            .unwrap()
            .kind,
        CustodyTaskKind::RepairAndVerify
    );

    session
        .report_custody_check_failure(&caller, target(), version, TARGET_A, &mut entropy)
        .unwrap();
    assert!(!is_ready(&mut changed));

    // 5. Completing replica check clears pending_custody_tasks while keeping recheck index.
    let mut check = session
        .begin_custody_replica_check(
            &caller,
            TARGET_A,
            FileReadRequest {
                target: target(),
                version: fact_id,
                proofs: &[],
            },
            &key,
        )
        .unwrap();
    loop {
        match session
            .next_custody_replica_step(&caller, &mut check)
            .unwrap()
        {
            CustodyReplicaCheckStep::NeedBundle(_) => session
                .supply_custody_replica_bundle(&caller, &mut check, &bundle)
                .unwrap(),
            CustodyReplicaCheckStep::NeedBodyObject(id) => session
                .supply_custody_replica_object(
                    &caller,
                    &mut check,
                    &objects.read(id).unwrap().unwrap(),
                )
                .unwrap(),
            CustodyReplicaCheckStep::Complete => break,
        }
    }
    session
        .finish_custody_replica_check(&caller, check, &mut entropy)
        .unwrap();
    assert!(is_ready(&mut changed));
    changed = Box::pin(session.protection_changed(&caller).unwrap());
    assert!(session.pending_custody_tasks(&caller).unwrap().is_empty());
    assert_eq!(session.custody_task_for(&caller, task_key).unwrap(), None);
    assert_eq!(
        session
            .custody_recheck_task(&caller, task_key)
            .unwrap()
            .unwrap()
            .kind,
        CustodyTaskKind::Verify
    );
    assert_eq!(
        session
            .custody_target_recheck_keys(&caller, TARGET_A)
            .unwrap(),
        vec![task_key]
    );

    // 6. Revoking target wakes subscribers and clears recheck keys too.
    session
        .revoke_recovery_target(&caller, TARGET_A, &mut entropy)
        .unwrap();
    assert!(is_ready(&mut changed));
    assert!(session.pending_custody_tasks(&caller).unwrap().is_empty());
    assert_eq!(
        session.custody_recheck_task(&caller, task_key).unwrap(),
        None
    );
    assert!(
        session
            .custody_target_recheck_keys(&caller, TARGET_A)
            .unwrap()
            .is_empty()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn protection_changed_wakes_on_peer_retirement_uncertain_writes_and_lock() {
    use std::future::Future;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::task::{Context, Poll, Wake, Waker};

    struct FlagWake(AtomicBool);
    impl Wake for FlagWake {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Release);
        }
    }

    fn is_ready(fut: &mut Pin<Box<peer_workflows::ProtectionChanged>>) -> bool {
        let flag = Arc::new(FlagWake(AtomicBool::new(false)));
        let waker = Waker::from(flag);
        let mut cx = Context::from_waker(&waker);
        matches!(fut.as_mut().poll(&mut cx), Poll::Ready(()))
    }

    let alice = Actor::new(32);
    let mut entropy = Entropy(0x91);
    let peer_key = DeviceSigningKey::generate(&mut entropy).unwrap();
    let peer_receiving = HpkeReceivingKey::generate(&mut entropy).unwrap();
    let peer_subject = replica_kernel::Subject {
        user: alice.subject.user,
        device: peer_key.device_id(),
    };
    let fault = Rc::new(Cell::new(None));
    let repo = FaultRepository {
        inner: TestRepository::default(),
        fault: fault.clone(),
    };
    let (mut session, _manager) = setup_repository_ready(repo, &[&alice], 0x90);
    let enroll = user_record(
        &alice,
        alice.genesis.id(),
        DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    alice.subject.user,
                    EndpointId::from_bytes([0x41; 32]),
                    peer_receiving.public_key(),
                    &peer_key,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        1,
    );
    let enroll_id = UserControlId::from_object_id(enroll.object_id());
    session
        .apply_control(
            ControlTransition::ObserveUser(Box::new(enroll)),
            &mut entropy,
        )
        .unwrap();

    let caller = alice.caller(session.kernel().unwrap());
    session
        .approve_recovery_target(
            &caller,
            TARGET_A,
            RecoveryTargetSpec {
                actor: CustodyActor::PeerDevice(peer_subject),
                durability: CustodyDurability::IndependentDurable,
            },
            &mut entropy,
        )
        .unwrap();

    // 1. Peer device retirement via ObserveUser wakes protection_changed.
    let mut changed = Box::pin(session.protection_changed(&caller).unwrap());
    assert!(!is_ready(&mut changed));
    let retire = user_record(
        &alice,
        enroll_id,
        DeviceChanges {
            enroll: vec![],
            retire: CanonicalSet::new(vec![peer_subject.device]),
            next_manager: None,
        },
        2,
    );
    session
        .apply_control(
            ControlTransition::ObserveUser(Box::new(retire)),
            &mut entropy,
        )
        .unwrap();
    assert!(is_ready(&mut changed));

    // 2. Uncertain AfterCommit write on custody target still wakes protection_changed.
    let custodian = CustodianSigningKey::generate(&mut entropy).unwrap();
    changed = Box::pin(session.protection_changed(&caller).unwrap());
    fault.set(Some(Fault::AfterCommit));
    assert!(matches!(
        session.approve_recovery_target(
            &caller,
            TARGET_B,
            RecoveryTargetSpec {
                actor: CustodyActor::Custodian(custodian.custodian_id()),
                durability: CustodyDurability::IndependentDurable,
            },
            &mut entropy,
        ),
        Err(IntentError::Repository(RepositoryError::OutcomeUnknown))
    ));
    assert!(is_ready(&mut changed));

    // 3. Recovery wakes pre-existing waiters, and session.lock() wakes subscribers too.
    session.recover(&mut entropy).unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    changed = Box::pin(session.protection_changed(&caller).unwrap());
    session.lock().unwrap();
    assert!(is_ready(&mut changed));
}

#[cfg(target_os = "linux")]
mod linux_sqlite {
    use std::process::Command;

    use local_repository::{FileObjectRepository, SqliteRepository};

    use super::support::durable::{ExitRepository, Scratch, assert_no_secrets};
    use super::*;

    const SECRET_PLAINTEXT: &[u8] = b"confidential-sqlite-file-protection-payload-bytes";

    #[test]
    fn sqlite_crash_seams_and_zero_plaintext_or_key_leakage_on_disk() {
        for (seam, after_commit) in [(1usize, false), (1, true), (3, false), (3, true)] {
            let alice = Actor::new(14);
            let scratch = Scratch::new("file-protection");
            let database = scratch.0.join("repository.sqlite");
            let object_root = scratch.0.join("objects");

            let (mut session, manager) = setup_repository_ready(
                SqliteRepository::create(&database).unwrap(),
                &[&alice],
                0xf0,
            );
            make_ready(&mut session, &alice, &manager, vec![]);
            let mut objects = FileObjectRepository::create(&object_root, STORE).unwrap();
            let mut entropy = Entropy(0x90);
            let key = index();
            let (_, version, _) = commit_and_check_closure(
                &mut session,
                &mut objects,
                &alice,
                &key,
                &[SECRET_PLAINTEXT],
                OperationId::from_bytes([0x45; 32]),
                &mut entropy,
            );
            let phase = phase_secret(session.kernel().unwrap(), &alice);
            let caller = alice.caller(session.kernel().unwrap());
            let custodian = CustodianSigningKey::generate(&mut entropy).unwrap();
            session
                .approve_recovery_target(
                    &caller,
                    TARGET_A,
                    RecoveryTargetSpec {
                        actor: CustodyActor::Custodian(custodian.custodian_id()),
                        durability: CustodyDurability::IndependentDurable,
                    },
                    &mut entropy,
                )
                .unwrap();
            drop(session.into_repository());
            drop(objects);

            let output = Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "file_protection::linux_sqlite::sqlite_file_protection_crash_worker",
                    "--ignored",
                    "--nocapture",
                ])
                .env("NOOSALT_TEST_PROTECTION_ROOT", &scratch.0)
                .env("NOOSALT_TEST_PROTECTION_SEAM", seam.to_string())
                .env(
                    "NOOSALT_TEST_PROTECTION_AFTER",
                    if after_commit { "1" } else { "0" },
                )
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "seam {seam}/{after_commit}: {}",
                String::from_utf8_lossy(&output.stderr)
            );

            let reopened = ResourceSession::open(
                SqliteRepository::open(&database).unwrap(),
                STORE,
                store_key(),
                &mut Entropy(0xa0),
            )
            .unwrap();
            let caller = alice.caller(reopened.kernel().unwrap());
            let status = reopened
                .file_protection_status(&caller, target(), version)
                .unwrap();
            let expected_phase = match (seam, after_commit) {
                (1, false) => FileProtectionPhase::LocalOnly,
                (1, true) | (3, false) => FileProtectionPhase::Protecting,
                (3, true) => FileProtectionPhase::ExtraReplicaVerified,
                _ => unreachable!(),
            };
            assert_eq!(status.phase, expected_phase);

            assert_no_secrets(
                &scratch.0,
                &[
                    SECRET_PLAINTEXT,
                    key.expose_secret(),
                    phase.expose_secret(),
                    store_key().expose_secret(),
                    alice.root.expose_words().as_str().as_bytes(),
                ],
            );
        }
    }

    #[test]
    #[ignore = "subprocess crash worker for sqlite_crash_seams_and_zero_plaintext_or_key_leakage_on_disk"]
    fn sqlite_file_protection_crash_worker() {
        let root = std::path::PathBuf::from(
            std::env::var_os("NOOSALT_TEST_PROTECTION_ROOT").expect("missing root"),
        );
        let seam: usize = std::env::var("NOOSALT_TEST_PROTECTION_SEAM")
            .unwrap()
            .parse()
            .unwrap();
        let after = std::env::var("NOOSALT_TEST_PROTECTION_AFTER").unwrap() == "1";

        let alice = Actor::new(14);
        let mut worker_entropy = Entropy(0x90);
        let key = index();
        let database = root.join("repository.sqlite");
        let object_root = root.join("objects");
        let mut objects = FileObjectRepository::open(&object_root).unwrap();
        let mut session = ResourceSession::open(
            ExitRepository {
                inner: SqliteRepository::open(&database).unwrap(),
                commits: 0,
                exit: Some((seam, after)),
            },
            STORE,
            store_key(),
            &mut worker_entropy,
        )
        .unwrap();
        let caller = alice.caller(session.kernel().unwrap());
        let targets = session.recovery_targets(&caller).unwrap();
        assert_eq!(targets.len(), 1);
        let CustodyActor::Custodian(expected_custodian_id) = targets[0].spec.actor else {
            panic!("expected custodian target");
        };

        let (fact_id, custodian) = {
            let (mut temp_session, temp_manager) = setup_ready(&[&alice]);
            make_ready(&mut temp_session, &alice, &temp_manager, vec![]);
            let mut temp_objects = CountObjects::default();
            let mut temp_entropy = Entropy(0x90);
            let (fid, _, _) = commit_and_check_closure(
                &mut temp_session,
                &mut temp_objects,
                &alice,
                &key,
                &[SECRET_PLAINTEXT],
                OperationId::from_bytes([0x45; 32]),
                &mut temp_entropy,
            );
            let ck = CustodianSigningKey::generate(&mut temp_entropy).unwrap();
            assert_eq!(ck.custodian_id(), expected_custodian_id);
            (fid, ck)
        };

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
        let version = FileVersionId::from_fact_id(fact_id);

        // Commit #1: prepare_file_protection
        session
            .prepare_file_protection(&caller, BACKUP_A, &closure, &mut worker_entropy)
            .unwrap();
        let bundle = session
            .read_file_protection_bundle(&caller, target(), version)
            .unwrap();

        // Commit #2: record_custody_receipt
        let receipt = sign_custodian_receipt(
            CustodyReceiptClaimV1 {
                profile: PROFILE,
                destination: TARGET_A,
                actor: CustodyActor::Custodian(custodian.custodian_id()),
                custodian_store: CUSTODIAN_STORE_A,
                owner: alice.subject.user,
                target: target(),
                version,
                backup: BACKUP_A,
                bundle_object: bundle.id(),
                body_objects: closure.content().body().objects().clone(),
                durability: CustodyDurability::IndependentDurable,
            },
            &custodian,
        )
        .unwrap();
        session
            .record_custody_receipt(&caller, receipt, &mut worker_entropy)
            .unwrap();

        // Commit #3: finish_custody_replica_check
        let mut check = session
            .begin_custody_replica_check(
                &caller,
                TARGET_A,
                FileReadRequest {
                    target: target(),
                    version: fact_id,
                    proofs: &[],
                },
                &key,
            )
            .unwrap();
        loop {
            match session
                .next_custody_replica_step(&caller, &mut check)
                .unwrap()
            {
                CustodyReplicaCheckStep::NeedBundle(_) => session
                    .supply_custody_replica_bundle(&caller, &mut check, &bundle)
                    .unwrap(),
                CustodyReplicaCheckStep::NeedBodyObject(id) => session
                    .supply_custody_replica_object(
                        &caller,
                        &mut check,
                        &objects.read(id).unwrap().unwrap(),
                    )
                    .unwrap(),
                CustodyReplicaCheckStep::Complete => break,
            }
        }
        session
            .finish_custody_replica_check(&caller, check, &mut worker_entropy)
            .unwrap();
    }
}
