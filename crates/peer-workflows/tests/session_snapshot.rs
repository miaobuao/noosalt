use std::cell::{Cell, RefCell};
use std::collections::BTreeSet;
use std::rc::Rc;

use peer_workflows::{
    IntentError, ObjectWorkInput, ObjectWorkPhase, RecoveryTargetSpec, ResourceSession,
};
use protocol_crypto::{
    DeviceSigner, DeviceSigningKey, DomainIndexKey, ManagementSigningKey, seal_object,
};
use protocol_types::cipher::CipherKind;
use protocol_types::local::{LocalRecordPurpose, RecordRevision};
use protocol_types::recovery::{CustodyActor, CustodyDurability};
use protocol_types::seal::HistorySealIndex;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, Role};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::repository::{
    ObjectRepository, Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use replica_kernel::retention::{ObjectState, ProtectionReason, ProtectionRoot};
use replica_kernel::{ControlEvidenceKey, ControlTransition, GrantAudience, Kernel};

mod support;
use support::*;

struct TrackingRepository {
    inner: TestRepository,
    read_count: Rc<Cell<usize>>,
    read_keys: Rc<RefCell<BTreeSet<LocalRecordId>>>,
}

impl TrackingRepository {
    fn new(inner: TestRepository) -> Self {
        Self {
            inner,
            read_count: Rc::new(Cell::new(0)),
            read_keys: Rc::new(RefCell::new(BTreeSet::new())),
        }
    }
}

impl Repository for TrackingRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.read_count.set(self.read_count.get() + 1);
        self.read_keys.borrow_mut().insert(key);
        self.inner.read(key)
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        self.inner.commit(transaction)
    }
}

fn entry_record_key(sequence: u64) -> LocalRecordId {
    store_key().record_id(
        STORE,
        LocalRecordPurpose::SessionEntry,
        &sequence.to_be_bytes(),
    )
}

fn snapshot_record_key() -> LocalRecordId {
    store_key().record_id(
        STORE,
        LocalRecordPurpose::SessionSnapshot,
        b"session-snapshot-v1",
    )
}

fn frontier_record_key() -> LocalRecordId {
    store_key().record_id(
        STORE,
        LocalRecordPurpose::SessionFrontier,
        b"session-frontier-v1",
    )
}

fn rotate_domain<R: Repository>(
    session: &mut ResourceSession<R>,
    owner: &Actor,
    manager: &ManagementSigningKey,
    seed: u8,
) {
    let caller = owner.caller(session.kernel().unwrap());
    let prepared = session
        .kernel()
        .unwrap()
        .prepare_key_distribution(
            &caller,
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([seed; 32]),
            &DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
            &mut Entropy(seed),
        )
        .unwrap();
    let record = domain_record(
        session.kernel().unwrap(),
        owner,
        manager,
        DomainChange::RotateSecret {
            distribution: Box::new(prepared.distribution().clone()),
        },
        vec![],
        seed,
    );
    let id = DomainControlId::from_object_id(record.object_id());
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut Entropy(seed.wrapping_add(1)),
        )
        .unwrap();
    session
        .finish_domain(
            DOMAIN,
            id,
            &HistorySealIndex::empty(DOMAIN),
            &mut Entropy(seed.wrapping_add(2)),
        )
        .unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn compact_snapshot_recovers_identical_state_with_bounded_tail_reads() {
    let alice = Actor::new(0x10);
    let bob = Actor::new(0x20);
    let repo = TestRepository::default();
    let (mut session, manager) = setup_repository(repo.clone(), &[&alice, &bob], 0x30);
    let mut objects_repo = support::objects::TestObjects::default();
    let caller = alice.caller(session.kernel().unwrap());

    // Cache Alice's local keys so pairing, invitation, outbox, and file admission work.
    session
        .cache_local_private_key(&caller, &alice.device, &mut Entropy(0x31))
        .unwrap();
    session
        .cache_local_private_key(&caller, &alice.receiving, &mut Entropy(0x32))
        .unwrap();
    session
        .cache_local_private_key(&caller, &alice.manager, &mut Entropy(0x33))
        .unwrap();
    session
        .cache_local_private_key(&caller, &manager, &mut Entropy(0x34))
        .unwrap();

    // Rotate secret & cache phase secret + domain index key.
    rotate_domain(&mut session, &alice, &manager, 0x35);
    session
        .cache_current_phase_secret_with_stored_key(&caller, DOMAIN, &mut Entropy(0x38))
        .unwrap();
    session
        .cache_current_domain_index_key_with_stored_key(&caller, DOMAIN, &mut Entropy(0x39))
        .unwrap();

    // Populate multiple indices BEFORE compacting:
    // 1. Retention object + protection root.
    let sealed_obj = seal_object(
        DOMAIN,
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        b"snapshot-retention-payload",
        &mut Entropy(0x3a),
    )
    .unwrap();
    let retention_root_id = RetentionRootId::from_bytes([0x51; 32]);
    session
        .protect_objects(
            ProtectionRoot {
                id: retention_root_id,
                reason: ProtectionReason::OfflineAvailability,
                objects: CanonicalSet::new(vec![sealed_obj.object.id()]),
            },
            &mut Entropy(0x3b),
        )
        .unwrap();
    session
        .publish_object(&mut objects_repo, &sealed_obj.object, &mut Entropy(0x3c))
        .unwrap();

    // 2. ObjectWork staged BEFORE snapshot (rev 1), to be published in tail (rev 2)!
    let work_id = ObjectWorkId::from_bytes([0x52; 32]);
    let target = ResourceRef {
        domain: DOMAIN,
        resource: RESOURCE,
    };
    let work_handle = session.kernel().unwrap().open_local_work(&caller).unwrap();
    let staged_status = session
        .stage_object_work(
            &mut objects_repo,
            &work_handle,
            work_id,
            &ObjectWorkInput {
                target,
                base: None,
                kind: CipherKind::DataChunk,
                storage_children: CanonicalSet::new(vec![]),
                plaintext: b"work-before-snapshot",
            },
            &mut Entropy(0x3d),
        )
        .unwrap();
    assert_eq!(staged_status.phase, ObjectWorkPhase::Staged);

    // 3. Pairing approver ceremony.
    let alice_endpoint = EndpointId::from_bytes([0x10; 32]);
    let pairing_offer = session
        .create_pairing_offer(&caller, PROFILE, alice_endpoint, &mut Entropy(0x3e))
        .unwrap();
    let ceremony_id = pairing_offer.ceremony;

    // 4. Domain invitation.
    let inv_created = session
        .create_domain_invitation(
            &caller,
            PROFILE,
            DOMAIN,
            None,
            Role::Viewer,
            true,
            GrantAudience::Open { max_uses: Some(5) },
            None,
            alice_endpoint,
            &mut Entropy(0x3f),
        )
        .unwrap();
    let invitation_id = inv_created.invitation_id();

    // 5. Recovery target approval.
    let target_id = RecoveryTargetId::from_bytes([0x53; 32]);
    let custodian_key = DeviceSigningKey::generate(&mut Entropy(0x40)).unwrap();
    session
        .approve_recovery_target(
            &caller,
            target_id,
            RecoveryTargetSpec {
                actor: CustodyActor::Custodian(CustodianId::from_bytes(
                    *custodian_key.device_id().as_bytes(),
                )),
                durability: CustodyDurability::IndependentDurable,
            },
            &mut Entropy(0x41),
        )
        .unwrap();

    // 6. Enqueue a domain outbox entry via Bob (non-host Manager).
    let add_bob = domain_record(
        session.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Manager {
                editors: true,
                viewers: true,
            }),
        },
        vec![],
        0x42,
    );
    let add_bob_id = DomainControlId::from_object_id(add_bob.object_id());
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(add_bob)),
            &mut Entropy(0x43),
        )
        .unwrap();
    session
        .finish_domain(
            DOMAIN,
            add_bob_id,
            &HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x44),
        )
        .unwrap();
    rotate_domain(&mut session, &alice, &manager, 0x45);
    session
        .cache_current_phase_secret_with_stored_key(&caller, DOMAIN, &mut Entropy(0x48))
        .unwrap();
    let bob_caller = bob.caller(session.kernel().unwrap());
    session
        .cache_local_private_key(&bob_caller, &bob.device, &mut Entropy(0x49))
        .unwrap();
    let outbox_op = OperationId::from_bytes([0x54; 32]);
    let charlie = Actor::new(0x55);
    session
        .execute_or_enqueue_domain_member(
            &bob_caller,
            outbox_op,
            DOMAIN,
            PROFILE,
            charlie.subject.user,
            Some(Role::Viewer),
            false,
            IntentNonce::from_bytes([0x56; 32]),
            &mut Entropy(0x4a),
        )
        .unwrap();

    // Compact snapshot now!
    assert!(session.compact_snapshot(&mut Entropy(0x60)).unwrap());
    // Re-calling with no new commits is a no-op.
    assert!(!session.compact_snapshot(&mut Entropy(0x61)).unwrap());

    let frontier_after_snap = repo.records.borrow()[&frontier_record_key()].revision.get() - 1;
    assert!(frontier_after_snap >= 10);
    let pruned_count = (1..=frontier_after_snap)
        .filter(|seq| !repo.records.borrow().contains_key(&entry_record_key(*seq)))
        .count();
    assert!(
        pruned_count >= 10,
        "expected non-control pre-snapshot entries to be pruned, got {pruned_count}"
    );
    assert!(
        !repo
            .records
            .borrow()
            .contains_key(&entry_record_key(frontier_after_snap)),
        "last pre-snapshot non-control SessionEntry {frontier_after_snap} must be pruned"
    );

    // Append tail events AFTER the snapshot:
    // A) Publish the pre-snapshot ObjectWork (mutates its encrypted record rev 1 -> rev 2!).
    let work_handle = session.kernel().unwrap().open_local_work(&caller).unwrap();
    let published = session
        .publish_object_work(&mut objects_repo, &work_handle, work_id, &mut Entropy(0x62))
        .unwrap();
    assert_eq!(published.phase, ObjectWorkPhase::Published);

    // B) Stage one more ObjectWork in the tail.
    let tail_work_id = ObjectWorkId::from_bytes([0x57; 32]);
    session
        .stage_object_work(
            &mut objects_repo,
            &work_handle,
            tail_work_id,
            &ObjectWorkInput {
                target,
                base: None,
                kind: CipherKind::DataChunk,
                storage_children: CanonicalSet::new(vec![]),
                plaintext: b"work-in-tail",
            },
            &mut Entropy(0x63),
        )
        .unwrap();

    let expected_checkpoint = session.kernel().unwrap().control_checkpoint();
    let expected_facts = session.kernel().unwrap().retained_fact_count();
    let expected_outbox = session.outbox_status(&bob_caller, outbox_op).unwrap();
    let expected_pairing = session
        .approver_pairing_status(&caller, ceremony_id)
        .unwrap();
    let expected_invitation = session
        .inviter_invitation_status(&caller, invitation_id)
        .unwrap();
    let expected_target = session.recovery_target_status(&caller, target_id).unwrap();
    let expected_alice_ev = session
        .local_control_evidence(ControlEvidenceKey::User(
            alice.subject.user,
            alice.genesis.id(),
        ))
        .unwrap();

    // Reopen through TrackingRepository and assert NO pre-snapshot SessionEntry was read!
    let tracking = TrackingRepository::new(repo);
    let read_keys = tracking.read_keys.clone();
    let reopened = ResourceSession::open(tracking, STORE, store_key(), &mut Entropy(0x70)).unwrap();

    for seq in 1..=frontier_after_snap {
        assert!(
            !read_keys.borrow().contains(&entry_record_key(seq)),
            "pre-snapshot SessionEntry {seq} must NOT be read during snapshot recovery"
        );
    }
    assert!(read_keys.borrow().contains(&snapshot_record_key()));
    assert!(
        read_keys
            .borrow()
            .contains(&entry_record_key(frontier_after_snap + 1))
    );

    // Verify every single restored subsystem matches identically!
    assert_eq!(
        reopened.kernel().unwrap().control_checkpoint(),
        expected_checkpoint
    );
    assert_eq!(
        reopened.kernel().unwrap().retained_fact_count(),
        expected_facts
    );
    let reopened_caller = alice.caller(reopened.kernel().unwrap());
    let reopened_bob_caller = bob.caller(reopened.kernel().unwrap());
    let reopened_work = reopened
        .kernel()
        .unwrap()
        .open_local_work(&reopened_caller)
        .unwrap();
    assert_eq!(
        reopened
            .retention()
            .unwrap()
            .object_state(sealed_obj.object.id()),
        ObjectState::Present
    );
    assert!(
        reopened
            .retention()
            .unwrap()
            .is_protected(sealed_obj.object.id())
    );
    assert_eq!(
        reopened
            .object_work_status(&reopened_work, work_id)
            .unwrap()
            .phase,
        ObjectWorkPhase::Published
    );
    assert_eq!(
        reopened
            .object_work_status(&reopened_work, tail_work_id)
            .unwrap()
            .phase,
        ObjectWorkPhase::Staged
    );
    assert_eq!(
        reopened
            .outbox_status(&reopened_bob_caller, outbox_op)
            .unwrap(),
        expected_outbox
    );
    assert_eq!(
        reopened
            .approver_pairing_status(&reopened_caller, ceremony_id)
            .unwrap(),
        expected_pairing
    );
    assert_eq!(
        reopened
            .inviter_invitation_status(&reopened_caller, invitation_id)
            .unwrap(),
        expected_invitation
    );
    assert_eq!(
        reopened
            .recovery_target_status(&reopened_caller, target_id)
            .unwrap(),
        expected_target
    );
    assert_eq!(
        reopened
            .local_control_evidence(ControlEvidenceKey::User(
                alice.subject.user,
                alice.genesis.id(),
            ))
            .unwrap(),
        expected_alice_ev
    );
    reopened
        .open_crypto_ready(&reopened_caller, DOMAIN)
        .unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn tampered_snapshot_or_mismatched_sequence_fails_closed() {
    let alice = Actor::new(0x11);
    let repo = TestRepository::default();
    let (mut session, manager) = setup_repository(repo.clone(), &[&alice], 0x40);
    let caller = alice.caller(session.kernel().unwrap());
    rotate_domain(&mut session, &alice, &manager, 0x41);
    session
        .cache_current_phase_secret(&caller, DOMAIN, &alice.receiving, &mut Entropy(0x44))
        .unwrap();

    // Save the frontier record BEFORE compacting so we can simulate sequence > frontier.count.
    let earlier_frontier = repo.records.borrow()[&frontier_record_key()].clone();

    let extra_dev = DeviceSigningKey::generate(&mut Entropy(0x45)).unwrap();
    let enroll_rec = user_record(
        &alice,
        alice.genesis.id(),
        DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    alice.subject.user,
                    EndpointId::from_bytes([0x46; 32]),
                    [0x47; 32],
                    &extra_dev,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        1,
    );
    session
        .apply_control(
            ControlTransition::ObserveUser(Box::new(enroll_rec)),
            &mut Entropy(0x48),
        )
        .unwrap();
    assert!(session.compact_snapshot(&mut Entropy(0x49)).unwrap());

    // 1. Tampering with snapshot ciphertext fails closed.
    let tampered_repo = TestRepository {
        records: Rc::new(RefCell::new(repo.records.borrow().clone())),
    };
    {
        let mut recs = tampered_repo.records.borrow_mut();
        let snap = recs.get_mut(&snapshot_record_key()).unwrap();
        snap.value.ciphertext[0] ^= 0xff;
    }
    assert!(ResourceSession::open(tampered_repo, STORE, store_key(), &mut Entropy(0x4a)).is_err());

    // 2. Rolling back SessionFrontier so snapshot.sequence > frontier.count fails closed.
    let rollback_repo = TestRepository {
        records: Rc::new(RefCell::new(repo.records.borrow().clone())),
    };
    rollback_repo
        .records
        .borrow_mut()
        .insert(frontier_record_key(), earlier_frontier);
    assert!(matches!(
        ResourceSession::open(rollback_repo, STORE, store_key(), &mut Entropy(0x4b)),
        Err(IntentError::InvalidSessionState)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recompacting_increments_revision_and_auto_compaction_triggers_at_256_commits() {
    let alice = Actor::new(0x12);
    let repo = TestRepository::default();
    let (mut session, _manager) = setup_repository(repo.clone(), &[&alice], 0x50);
    let mut objects_repo = support::objects::TestObjects::default();
    let caller = alice.caller(session.kernel().unwrap());
    let work_handle = session.kernel().unwrap().open_local_work(&caller).unwrap();
    let target = ResourceRef {
        domain: DOMAIN,
        resource: RESOURCE,
    };

    // Explicit re-compactions increment RecordRevision: 1 -> 2 -> 3.
    for expected_rev in 1..=3_u64 {
        let rev_byte = u8::try_from(expected_rev).unwrap();
        let mut id_bytes = [0u8; 32];
        id_bytes[0] = rev_byte;
        session
            .stage_object_work(
                &mut objects_repo,
                &work_handle,
                ObjectWorkId::from_bytes(id_bytes),
                &ObjectWorkInput {
                    target,
                    base: None,
                    kind: CipherKind::DataChunk,
                    storage_children: CanonicalSet::new(vec![]),
                    plaintext: &[rev_byte; 8],
                },
                &mut Entropy(0x60 + rev_byte),
            )
            .unwrap();
        assert!(
            session
                .compact_snapshot(&mut Entropy(0x70 + rev_byte))
                .unwrap()
        );
        let snap_rec = repo.records.borrow()[&snapshot_record_key()].clone();
        assert_eq!(
            snap_rec.revision,
            RecordRevision::from_u64(expected_rev).unwrap()
        );
    }

    // Reopen and verify snapshot_revision was preserved so the next compaction is rev 4.
    let mut session =
        ResourceSession::open(repo.clone(), STORE, store_key(), &mut Entropy(0x80)).unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    let work_handle = session.kernel().unwrap().open_local_work(&caller).unwrap();

    // Drive 256 `persist_event` commits without calling `compact_snapshot` manually!
    let mut entropy = Entropy(0x90);
    for i in 0..256_u32 {
        let mut id_bytes = [0u8; 32];
        id_bytes[..4].copy_from_slice(&(i + 1000).to_be_bytes());
        session
            .stage_object_work(
                &mut objects_repo,
                &work_handle,
                ObjectWorkId::from_bytes(id_bytes),
                &ObjectWorkInput {
                    target,
                    base: None,
                    kind: CipherKind::DataChunk,
                    storage_children: CanonicalSet::new(vec![]),
                    plaintext: &i.to_be_bytes(),
                },
                &mut entropy,
            )
            .unwrap();
    }

    // Auto-compaction MUST have incremented snapshot revision to 4!
    let auto_snap = repo.records.borrow()[&snapshot_record_key()].clone();
    assert_eq!(auto_snap.revision, RecordRevision::from_u64(4).unwrap());

    // Reopen via TrackingRepository and verify it skips the compacted journal prefix!
    let tracking = TrackingRepository::new(repo);
    let read_keys = tracking.read_keys.clone();
    let reopened = ResourceSession::open(tracking, STORE, store_key(), &mut Entropy(0xa0)).unwrap();
    for seq in 1..=256 {
        assert!(
            !read_keys.borrow().contains(&entry_record_key(seq)),
            "auto-compacted SessionEntry {seq} must not be read on open"
        );
    }
    let reopened_caller = alice.caller(reopened.kernel().unwrap());
    let reopened_work = reopened
        .kernel()
        .unwrap()
        .open_local_work(&reopened_caller)
        .unwrap();
    let mut last_id = [0u8; 32];
    last_id[..4].copy_from_slice(&1255_u32.to_be_bytes());
    assert_eq!(
        reopened
            .object_work_status(&reopened_work, ObjectWorkId::from_bytes(last_id))
            .unwrap()
            .phase,
        ObjectWorkPhase::Staged
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn commit_bundle_roundtrips_across_tail_and_compact_snapshot_reopen() {
    use peer_workflows::product::Host;
    use peer_workflows::{
        KeyHostInteraction, RecoveryMaterial, RecoveryMaterialError, RecoveryMaterialHost,
        RecoveryMaterialReceipt, RecoverySetupRequest,
    };

    #[allow(
        dead_code,
        reason = "shared test fixture or helper included across multiple integration tests"
    )]
    #[path = "startup/model.rs"]
    mod model;

    #[derive(Default)]
    struct CardHost {
        bytes: Option<identity_root::RecoveryCardBytes>,
    }

    impl CardHost {
        fn import(&self) -> Result<RecoveryMaterial, RecoveryMaterialError> {
            let bytes = self
                .bytes
                .as_ref()
                .ok_or(RecoveryMaterialError::UnknownMaterial)?;
            let card = identity_root::RecoveryCard::import(bytes.as_bytes())
                .map_err(|_| RecoveryMaterialError::InvalidMaterial)?;
            Ok(RecoveryMaterial::from_persisted_card(
                RecoveryTargetId::from_bytes([0x82; 32]),
                card,
            ))
        }
    }

    impl RecoveryMaterialHost for CardHost {
        fn target(&self) -> RecoveryTargetId {
            RecoveryTargetId::from_bytes([0x82; 32])
        }

        fn provision(
            &mut self,
            request: RecoverySetupRequest,
            interaction: KeyHostInteraction,
            entropy: &mut impl protocol_crypto::EntropySource,
        ) -> Result<RecoveryMaterial, RecoveryMaterialError> {
            if interaction != KeyHostInteraction::UserInitiated {
                return Err(RecoveryMaterialError::InteractionRequired);
            }
            if self.bytes.is_none() {
                let card = identity_root::RecoveryCard::generate(
                    request.operation,
                    request.profile,
                    entropy,
                )
                .map_err(|_| RecoveryMaterialError::InvalidMaterial)?;
                self.bytes = Some(card.expose_bytes());
            }
            self.import()
        }

        fn read(
            &mut self,
            receipt: RecoveryMaterialReceipt,
            interaction: KeyHostInteraction,
        ) -> Result<RecoveryMaterial, RecoveryMaterialError> {
            if interaction != KeyHostInteraction::UserInitiated {
                return Err(RecoveryMaterialError::InteractionRequired);
            }
            let material = self.import()?;
            if material.receipt() != receipt {
                return Err(RecoveryMaterialError::InvalidMaterial);
            }
            Ok(material)
        }
    }

    let model = Rc::new(model::Model::default());
    let mut keys = model::KeyHost::default();
    let mut cards = CardHost::default();
    let mut entropy = Entropy(0xb0);
    let mut host = Host::create_installation(
        model.repository(),
        |store| {
            Ok(support::objects::TestObjects {
                namespace: Some(store),
                ..Default::default()
            })
        },
        &mut keys,
        &mut cards,
        RecoverySetupRequest {
            target: RecoveryTargetId::from_bytes([0x82; 32]),
            operation: OperationId::from_bytes([0xb1; 32]),
            profile: IDENTITY_PROFILE,
        },
        EndpointId::from_bytes([0xb1; 32]),
        KeyHostInteraction::UserInitiated,
        &mut entropy,
    )
    .unwrap();
    let subject = host.status().subject.unwrap();
    let shared_objects = host.objects().clone();

    let space = SpaceId::from_bytes([0xb2; 32]);
    let summary = host
        .create_space(
            OperationId::from_bytes([0xb3; 32]),
            space,
            PROFILE,
            EntryName::new("BundleSnap").unwrap(),
            &mut entropy,
        )
        .unwrap();
    let target = ResourceRef {
        domain: summary.default_domain,
        resource: ResourceId::from_bytes([0xb4; 32]),
    };
    let (v1, _, _) = host
        .create_mounted_file(
            FileImportId::from_bytes([0xb5; 32]),
            OperationId::from_bytes([0xb6; 32]),
            summary.space.root_ref(),
            EntryName::new("bundle.bin").unwrap(),
            target,
            PROFILE,
            b"bundle-v1-body",
            &mut entropy,
        )
        .unwrap();
    host.with_session_and_objects(|session, _, _| {
        assert!(session.compact_snapshot(&mut entropy)?);
        Ok(())
    })
    .unwrap();

    // Commit another bundled edit in the tail AFTER compact_snapshot.
    host.save_file(
        FileImportId::from_bytes([0xb7; 32]),
        target,
        v1.version,
        b"bundle-v2-tail-body",
        &mut entropy,
    )
    .unwrap();
    drop(host);

    let mut reopened = Host::open_existing(
        model.repository(),
        |_| Ok(shared_objects.clone()),
        &mut keys,
        KeyHostInteraction::UserInitiated,
        &mut entropy,
    )
    .unwrap();
    reopened
        .unlock(
            subject,
            &mut keys,
            KeyHostInteraction::UserInitiated,
            &mut entropy,
        )
        .unwrap();
    assert_eq!(
        reopened.read_file(target).unwrap().bytes,
        b"bundle-v2-tail-body"
    );
    assert_eq!(
        reopened
            .list_directory(summary.space.root_ref())
            .unwrap()
            .entries
            .len(),
        1
    );
    assert_eq!(
        reopened.list_file_history(target).unwrap().versions.len(),
        2
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn deleting_compacted_snapshot_after_pruning_fails_closed() {
    let alice = Actor::new(0x13);
    let repo = TestRepository::default();
    let (mut session, _manager) = setup_repository(repo.clone(), &[&alice], 0xc0);
    let sealed_obj = seal_object(
        DOMAIN,
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        b"prune-target-payload",
        &mut Entropy(0xc0),
    )
    .unwrap();
    session
        .protect_objects(
            ProtectionRoot {
                id: RetentionRootId::from_bytes([0xc3; 32]),
                reason: ProtectionReason::OfflineAvailability,
                objects: CanonicalSet::new(vec![sealed_obj.object.id()]),
            },
            &mut Entropy(0xc1),
        )
        .unwrap();
    let snap_seq = repo.records.borrow()[&frontier_record_key()].revision.get() - 1;
    assert!(session.compact_snapshot(&mut Entropy(0xc2)).unwrap());
    assert!(
        !repo
            .records
            .borrow()
            .contains_key(&entry_record_key(snap_seq)),
        "pruned non-control entry {snap_seq} must be absent after compaction"
    );
    drop(session);
    repo.records.borrow_mut().remove(&snapshot_record_key());
    assert!(matches!(
        ResourceSession::open(repo, STORE, store_key(), &mut Entropy(0xc3)),
        Err(IntentError::InvalidSessionState)
    ));
}

#[cfg(unix)]
#[test]
fn compact_snapshot_prunes_compacted_entries_and_reclaims_sqlite_space() {
    use local_repository::SqliteRepository;

    let scratch = durable::Scratch::new("snapshot-prune");
    let db_path = scratch.0.join("store.sqlite");
    let sqlite = SqliteRepository::create(&db_path).unwrap();
    let alice = Actor::new(0x14);
    let (mut session, _manager) = setup_repository(sqlite, &[&alice], 0xd0);
    let mut objects_repo = support::objects::TestObjects::default();
    let caller = alice.caller(session.kernel().unwrap());
    let work_handle = session.kernel().unwrap().open_local_work(&caller).unwrap();
    let target = ResourceRef {
        domain: DOMAIN,
        resource: RESOURCE,
    };

    let mut entropy = Entropy(0xd1);
    for i in 0..200_u32 {
        let mut id_bytes = [0_u8; 32];
        id_bytes[..4].copy_from_slice(&i.to_be_bytes());
        session
            .stage_object_work(
                &mut objects_repo,
                &work_handle,
                ObjectWorkId::from_bytes(id_bytes),
                &ObjectWorkInput {
                    target,
                    base: None,
                    kind: CipherKind::DataChunk,
                    storage_children: CanonicalSet::new(vec![]),
                    plaintext: &[i.to_le_bytes()[0]; 1024],
                },
                &mut entropy,
            )
            .unwrap();
    }

    let sqlite_disk_bytes = |dir: &std::path::Path| -> u64 {
        ["store.sqlite", "store.sqlite-wal"]
            .into_iter()
            .filter_map(|name| std::fs::metadata(dir.join(name)).ok().map(|m| m.len()))
            .sum()
    };
    let wal_bytes = |dir: &std::path::Path| -> u64 {
        std::fs::metadata(dir.join("store.sqlite-wal"))
            .map(|m| m.len())
            .unwrap_or(0)
    };
    drop(session);
    assert_eq!(wal_bytes(&scratch.0), 0);
    let before_compact_bytes = sqlite_disk_bytes(&scratch.0);

    let mut session = ResourceSession::open(
        SqliteRepository::open(&db_path).unwrap(),
        STORE,
        store_key(),
        &mut entropy,
    )
    .unwrap();
    assert!(session.compact_snapshot(&mut entropy).unwrap());
    drop(session);
    assert_eq!(wal_bytes(&scratch.0), 0);
    let after_compact_bytes = sqlite_disk_bytes(&scratch.0);
    assert!(
        after_compact_bytes < before_compact_bytes,
        "expected sqlite disk usage to shrink after compact+prune: before={before_compact_bytes} after={after_compact_bytes}"
    );

    // Add a post-compaction tail commit, drop, and reopen cleanly.
    let mut session = ResourceSession::open(
        SqliteRepository::open(&db_path).unwrap(),
        STORE,
        store_key(),
        &mut entropy,
    )
    .unwrap();
    let caller = alice.caller(session.kernel().unwrap());
    let work_handle = session.kernel().unwrap().open_local_work(&caller).unwrap();
    let mut tail_id_bytes = [0_u8; 32];
    tail_id_bytes[..4].copy_from_slice(&999_u32.to_be_bytes());
    let tail_id = ObjectWorkId::from_bytes(tail_id_bytes);
    session
        .stage_object_work(
            &mut objects_repo,
            &work_handle,
            tail_id,
            &ObjectWorkInput {
                target,
                base: None,
                kind: CipherKind::DataChunk,
                storage_children: CanonicalSet::new(vec![]),
                plaintext: b"tail-work-payload",
            },
            &mut entropy,
        )
        .unwrap();
    drop(session);

    let sqlite = SqliteRepository::open(&db_path).unwrap();
    let pruned_keys: Vec<_> = (5..=200_u64).map(entry_record_key).collect();
    assert!(
        sqlite
            .read_fingerprints(&pruned_keys)
            .unwrap()
            .iter()
            .all(Option::is_none)
    );
    let reopened = ResourceSession::open(sqlite, STORE, store_key(), &mut Entropy(0xe0)).unwrap();
    let reopened_caller = alice.caller(reopened.kernel().unwrap());
    let reopened_work = reopened
        .kernel()
        .unwrap()
        .open_local_work(&reopened_caller)
        .unwrap();
    assert_eq!(
        reopened
            .object_work_status(&reopened_work, tail_id)
            .unwrap()
            .phase,
        ObjectWorkPhase::Staged
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn retain_replica_batch_roundtrips_across_tail_and_compact_snapshot_reopen() {
    use protocol_types::replication::SessionRole;
    use replica_kernel::files::{FileContentRef, FileVersion, ResourceFact, ResourceMetadata};
    use replica_kernel::objects::{ManifestNode, ManifestPosition, seal_manifest};
    use replica_kernel::replication::AuthenticatedConnection;

    let alice = Actor::new(0xc1);
    let bob = Actor::new(0xc2);
    let mut entropy = Entropy(0xc3);
    let (mut seed_session, manager) =
        setup_repository(TestRepository::default(), &[&alice, &bob], 0xc4);
    set_member_ready(
        &mut seed_session,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Viewer),
        vec![],
        0x61,
    );

    let sender_repo = seed_session.into_repository();
    let receiver_repo = TestRepository {
        records: Rc::new(RefCell::new(sender_repo.records.borrow().clone())),
    };
    let sender =
        ResourceSession::open(sender_repo, STORE, store_key(), &mut Entropy(0xc5)).unwrap();
    let mut receiver = ResourceSession::open(
        receiver_repo.clone(),
        STORE,
        store_key(),
        &mut Entropy(0xc6),
    )
    .unwrap();

    let empty_root = seal_manifest(
        DOMAIN,
        &ManifestNode::EmptyRoot,
        ManifestPosition::Root,
        &mut entropy,
    )
    .unwrap();
    let content = FileContentRef::new(empty_root.descriptor).unwrap();
    let sk = sender.kernel().unwrap();
    let policy = sk.authority(DOMAIN).unwrap().current_control().unwrap();
    let author = alice.reference(sk);
    let f1 = seal_fact(
        sk,
        &alice,
        ResourceFact {
            domain: DOMAIN,
            resource: RESOURCE,
            profile: PROFILE,
            author,
            policy,
            parents: CanonicalSet::new(vec![]),
            metadata: ResourceMetadata::File(FileVersion::genesis(
                content.clone(),
                ResourceWritePolicy::DomainEditors,
            )),
            write_grant: None,
        },
    );
    let f2 = seal_fact(
        sk,
        &alice,
        ResourceFact {
            domain: DOMAIN,
            resource: RESOURCE,
            profile: PROFILE,
            author,
            policy,
            parents: CanonicalSet::new(vec![f1.id()]),
            metadata: ResourceMetadata::File(FileVersion::next(content.clone(), None)),
            write_grant: None,
        },
    );
    let f3 = seal_fact(
        sk,
        &alice,
        ResourceFact {
            domain: DOMAIN,
            resource: RESOURCE,
            profile: PROFILE,
            author,
            policy,
            parents: CanonicalSet::new(vec![f2.id()]),
            metadata: ResourceMetadata::File(FileVersion::next(content, None)),
            write_grant: None,
        },
    );

    let connect_pair = |a: &Kernel, b: &Kernel| {
        let conn_a = AuthenticatedConnection::new(
            alice.genesis.device.endpoint,
            bob.genesis.device.endpoint,
            SessionRole::Initiator,
        );
        let conn_b = AuthenticatedConnection::new(
            bob.genesis.device.endpoint,
            alice.genesis.device.endpoint,
            SessionRole::Responder,
        );
        let mut e = Entropy(0x90);
        let a_start = a
            .begin_device_session(&alice.caller(a), &conn_a, PROFILE, bob.subject, &mut e)
            .unwrap();
        let b_start = b
            .begin_device_session(&bob.caller(b), &conn_b, PROFILE, alice.subject, &mut e)
            .unwrap();
        let hello = a_start.hello().clone();
        let a_pending = a
            .prove_device_session(a_start, b_start.hello(), &alice.device)
            .unwrap();
        let b_pending = b
            .prove_device_session(b_start, &hello, &bob.device)
            .unwrap();
        let proof = a_pending.proof().clone();
        let a_sess = a
            .finish_device_session(a_pending, b_pending.proof())
            .unwrap();
        let b_sess = b.finish_device_session(b_pending, &proof).unwrap();
        ((conn_a, a_sess), (conn_b, b_sess))
    };

    // Retain out-of-order [f2, f1] in one RetainReplicaBatch, compact into snapshot.
    let (_la, lb) = connect_pair(sender.kernel().unwrap(), receiver.kernel().unwrap());
    let outcome = receiver
        .receive_replica_candidates_batch(
            &lb.1,
            &lb.0,
            DOMAIN,
            vec![f2.original().clone(), f1.original().clone()],
            &mut entropy,
        )
        .unwrap();
    assert_eq!(outcome.retained.len(), 2);
    assert!(outcome.deferred.is_empty());
    assert!(outcome.missing_dependencies.is_empty());
    assert!(receiver.compact_snapshot(&mut entropy).unwrap());
    drop(lb);
    drop(receiver);

    // Reopen across snapshot, retain f3 in the post-compaction tail via RetainReplicaBatch.
    let mut reopened = ResourceSession::open(
        receiver_repo.clone(),
        STORE,
        store_key(),
        &mut Entropy(0xc7),
    )
    .unwrap();
    assert!(
        reopened
            .kernel()
            .unwrap()
            .has_resource_fact(DOMAIN, RESOURCE, f1.id())
            .unwrap()
    );
    assert!(
        reopened
            .kernel()
            .unwrap()
            .has_resource_fact(DOMAIN, RESOURCE, f2.id())
            .unwrap()
    );

    let (_la2, lb2) = connect_pair(sender.kernel().unwrap(), reopened.kernel().unwrap());
    let outcome2 = reopened
        .receive_replica_candidates_batch(
            &lb2.1,
            &lb2.0,
            DOMAIN,
            vec![f3.original().clone()],
            &mut entropy,
        )
        .unwrap();
    assert_eq!(outcome2.retained.len(), 1);
    drop(lb2);
    drop(reopened);

    // Final reopen checks all 3 facts across snapshot + tail.
    let final_session =
        ResourceSession::open(receiver_repo, STORE, store_key(), &mut Entropy(0xc8)).unwrap();
    let fk = final_session.kernel().unwrap();
    for fact_id in [f1.id(), f2.id(), f3.id()] {
        assert!(fk.has_resource_fact(DOMAIN, RESOURCE, fact_id).unwrap());
    }
}

fn replay_segment_record_key(index: u64) -> LocalRecordId {
    let mut locator = [0_u8; 29];
    locator[..21].copy_from_slice(b"session-replay-seg-v1");
    locator[21..].copy_from_slice(&index.to_be_bytes());
    store_key().record_id(STORE, LocalRecordPurpose::SessionSnapshot, &locator)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn segmented_snapshot_appends_immutable_segments_and_fails_closed_on_missing_or_tampered_segment() {
    let alice = Actor::new(0xd1);
    let repo = TestRepository::default();
    let (mut session, manager) = setup_repository(repo.clone(), &[&alice], 0xd2);
    let mut objects_repo = support::objects::TestObjects::default();
    let caller = alice.caller(session.kernel().unwrap());
    session
        .cache_local_private_key(&caller, &alice.device, &mut Entropy(0xd3))
        .unwrap();
    session
        .cache_local_private_key(&caller, &alice.receiving, &mut Entropy(0xd4))
        .unwrap();
    session
        .cache_local_private_key(&caller, &alice.manager, &mut Entropy(0xd5))
        .unwrap();
    session
        .cache_local_private_key(&caller, &manager, &mut Entropy(0xd6))
        .unwrap();
    rotate_domain(&mut session, &alice, &manager, 0xd7);
    session
        .cache_current_phase_secret_with_stored_key(&caller, DOMAIN, &mut Entropy(0xd8))
        .unwrap();
    session
        .cache_current_domain_index_key_with_stored_key(&caller, DOMAIN, &mut Entropy(0xd9))
        .unwrap();

    // Compact #1 -> creates immutable segment 0.
    assert!(session.compact_snapshot(&mut Entropy(0xda)).unwrap());
    let seg0_key = replay_segment_record_key(0);
    let seg0_before = repo.records.borrow()[&seg0_key].clone();
    assert_eq!(seg0_before.revision, RecordRevision::FIRST);

    // Add more events (including cached objects + batch GC) and compact #2 -> creates segment 1.
    let cache1 = seal_object(
        DOMAIN,
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        b"gc-batch-obj-1",
        &mut Entropy(0xdb),
    )
    .unwrap();
    let cache2 = seal_object(
        DOMAIN,
        CipherKind::DataChunk,
        CanonicalSet::new(vec![]),
        b"gc-batch-obj-2",
        &mut Entropy(0xdc),
    )
    .unwrap();
    session
        .cache_object(&mut objects_repo, &cache1.object, &mut Entropy(0xdd))
        .unwrap();
    session
        .cache_object(&mut objects_repo, &cache2.object, &mut Entropy(0xde))
        .unwrap();
    let evicted = session
        .collect_unprotected_objects(
            &mut objects_repo,
            &CanonicalSet::new(vec![cache1.object.id(), cache2.object.id()]),
            &mut Entropy(0xdf),
        )
        .unwrap();
    assert_eq!(evicted, 2);
    assert_eq!(objects_repo.read(cache1.object.id()).unwrap(), None);
    assert_eq!(objects_repo.read(cache2.object.id()).unwrap(), None);

    // Stage work and compact #2 -> segment 1 is written while segment 0 stays byte-identical.
    let caller = alice.caller(session.kernel().unwrap());
    let work_handle = session.kernel().unwrap().open_local_work(&caller).unwrap();
    let work_id = ObjectWorkId::from_bytes([0xe1; 32]);
    session
        .stage_object_work(
            &mut objects_repo,
            &work_handle,
            work_id,
            &ObjectWorkInput {
                target: ResourceRef {
                    domain: DOMAIN,
                    resource: RESOURCE,
                },
                base: None,
                kind: CipherKind::DataChunk,
                storage_children: CanonicalSet::new(vec![]),
                plaintext: b"seg1-work",
            },
            &mut Entropy(0xe2),
        )
        .unwrap();
    assert!(session.compact_snapshot(&mut Entropy(0xe3)).unwrap());
    let seg1_key = replay_segment_record_key(1);
    assert_eq!(repo.records.borrow()[&seg0_key], seg0_before);
    assert!(repo.records.borrow().contains_key(&seg1_key));
    drop(session);

    // Reopen cleanly across segments 0 and 1.
    let reopened =
        ResourceSession::open(repo.clone(), STORE, store_key(), &mut Entropy(0xe4)).unwrap();
    assert_eq!(
        reopened
            .retention()
            .unwrap()
            .object_state(cache1.object.id()),
        ObjectState::Missing
    );
    assert_eq!(
        reopened
            .retention()
            .unwrap()
            .object_state(cache2.object.id()),
        ObjectState::Missing
    );
    drop(reopened);

    // Tampering with segment 0's ciphertext must fail closed.
    let tampered_repo = TestRepository {
        records: Rc::new(RefCell::new(repo.records.borrow().clone())),
    };
    {
        let mut records = tampered_repo.records.borrow_mut();
        let rec = records.get_mut(&seg0_key).unwrap();
        let last = rec.value.ciphertext.len() - 1;
        rec.value.ciphertext[last] ^= 0xff;
    }
    assert!(ResourceSession::open(tampered_repo, STORE, store_key(), &mut Entropy(0xe5)).is_err());

    // Deleting segment 1 must fail closed.
    let missing_repo = TestRepository {
        records: Rc::new(RefCell::new(repo.records.borrow().clone())),
    };
    missing_repo.records.borrow_mut().remove(&seg1_key);
    assert!(matches!(
        ResourceSession::open(missing_repo, STORE, store_key(), &mut Entropy(0xe6)),
        Err(IntentError::InvalidSessionState)
    ));
}
