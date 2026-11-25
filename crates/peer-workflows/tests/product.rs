#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use identity_root::{RecoveryCard, RecoveryCardBytes};
use peer_workflows::product::{Host, ProductError};
use peer_workflows::{
    DirectoryEditBasis, IntentError, KeyHostInteraction, RecoveryMaterial, RecoveryMaterialError,
    RecoveryMaterialHost, RecoveryMaterialReceipt, RecoverySetupRequest,
};
use protocol_crypto::{DeviceSigningKey, EntropySource, EntropyUnavailable, ManagementSigningKey};
use protocol_types::control::ControlScope;
use protocol_types::{
    AccessDomainId, CanonicalSet, EndpointId, EntryName, FileImportId, IntentNonce, ObjectId,
    OperationId, RecoveryTargetId, ResourceId, ResourceRef, SpaceId,
};
use replica_kernel::authority::Role;
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::repository::ObjectRepository;
use replica_kernel::{
    Appointment, ControlEvidence, ControlRecord, ControlStatus, ControlTransition, Request,
    RuleError, SignedRequest,
};

use crate::model;
use crate::support;

use model::{KeyHost, Model};
use support::objects::TestObjects;
use support::{Actor, IDENTITY_PROFILE, PROFILE};

const USER: KeyHostInteraction = KeyHostInteraction::UserInitiated;
const TARGET: RecoveryTargetId = RecoveryTargetId::from_bytes([0x81; 32]);

/// Non-wrapping 256-bit counter stream for multi-megabyte imports.
struct CounterEntropy {
    seed: u64,
    counter: u64,
}

impl CounterEntropy {
    fn new(seed: u64) -> Self {
        Self { seed, counter: 1 }
    }
}

impl EntropySource for CounterEntropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        self.counter = self.counter.wrapping_add(1);
        let mut x = self.seed ^ self.counter.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        for chunk in output.as_chunks_mut::<8>().0 {
            x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = x;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^= z >> 31;
            chunk.copy_from_slice(&z.to_le_bytes());
        }
        Ok(())
    }
}

#[derive(Default)]
struct CardHost {
    bytes: Option<RecoveryCardBytes>,
}

impl CardHost {
    fn import(&self) -> Result<RecoveryMaterial, RecoveryMaterialError> {
        let bytes = self
            .bytes
            .as_ref()
            .ok_or(RecoveryMaterialError::UnknownMaterial)?;
        let card = RecoveryCard::import(bytes.as_bytes())
            .map_err(|_| RecoveryMaterialError::InvalidMaterial)?;
        Ok(RecoveryMaterial::from_persisted_card(TARGET, card))
    }
}

impl RecoveryMaterialHost for CardHost {
    fn target(&self) -> RecoveryTargetId {
        TARGET
    }

    fn provision(
        &mut self,
        request: RecoverySetupRequest,
        interaction: KeyHostInteraction,
        entropy: &mut impl EntropySource,
    ) -> Result<RecoveryMaterial, RecoveryMaterialError> {
        if interaction != USER {
            return Err(RecoveryMaterialError::InteractionRequired);
        }
        if self.bytes.is_none() {
            let card = RecoveryCard::generate(request.operation, request.profile, entropy)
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
        if interaction != USER {
            return Err(RecoveryMaterialError::InteractionRequired);
        }
        let material = self.import()?;
        if material.receipt() != receipt {
            return Err(RecoveryMaterialError::InvalidMaterial);
        }
        Ok(material)
    }
}

fn setup_request(seed: u8) -> RecoverySetupRequest {
    RecoverySetupRequest {
        target: TARGET,
        operation: OperationId::from_bytes([seed; 32]),
        profile: IDENTITY_PROFILE,
    }
}

fn op(tag: u8) -> OperationId {
    OperationId::from_bytes([tag; 32])
}

fn import_id(tag: u8) -> FileImportId {
    FileImportId::from_bytes([tag; 32])
}

fn new_in_memory_host(
    seed: u8,
) -> (
    Host<model::ModelRepository, TestObjects>,
    Rc<Model>,
    KeyHost,
    CardHost,
) {
    let model = Rc::new(Model::default());
    let mut keys = KeyHost::default();
    let mut cards = CardHost::default();
    let mut entropy = CounterEntropy::new(u64::from(seed) + 100);
    let host = Host::create_installation(
        model.repository(),
        |store| {
            Ok(TestObjects {
                namespace: Some(store),
                ..Default::default()
            })
        },
        &mut keys,
        &mut cards,
        setup_request(seed),
        EndpointId::from_bytes([seed; 32]),
        USER,
        &mut entropy,
    )
    .unwrap();
    (host, model, keys, cards)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn space_and_directory_workflows_are_idempotent_and_conflict_safe() {
    let (mut host, _, _, _) = new_in_memory_host(1);
    let mut entropy = CounterEntropy::new(11);
    let space = SpaceId::from_bytes([0x10; 32]);
    let name = EntryName::new("Engineering").unwrap();

    let summary = host
        .create_space(op(1), space, PROFILE, name.clone(), &mut entropy)
        .unwrap();
    assert_eq!(summary.space, space);
    assert_eq!(summary.default_domain, space.default_domain());
    assert_eq!(summary.root_directory, space.root_directory());
    assert!(summary.crypto_ready);
    assert_eq!(summary.member_count, 1);
    assert_eq!(summary.names.len(), 1);
    assert_eq!(summary.names[0].name, name);

    let fact_count_before = host
        .host()
        .session()
        .unwrap()
        .kernel()
        .unwrap()
        .retained_fact_count();
    let retried = host
        .create_space(op(1), space, PROFILE, name.clone(), &mut entropy)
        .unwrap();
    assert_eq!(retried, summary);
    assert_eq!(
        host.host()
            .session()
            .unwrap()
            .kernel()
            .unwrap()
            .retained_fact_count(),
        fact_count_before
    );

    let different = EntryName::new("Different").unwrap();
    assert!(matches!(
        host.create_space(op(1), space, PROFILE, different.clone(), &mut entropy),
        Err(ProductError::Intent(IntentError::OperationConflict))
    ));

    let spaces = host.list_spaces().unwrap();
    assert_eq!(spaces, vec![summary]);

    let renamed = EntryName::new("Platform").unwrap();
    let rename_fact = host
        .rename_space(op(2), space, renamed.clone(), &mut entropy)
        .unwrap();
    assert_eq!(
        host.rename_space(op(2), space, renamed.clone(), &mut entropy)
            .unwrap(),
        rename_fact
    );
    assert_eq!(
        host.space_summary(space)
            .unwrap()
            .names
            .iter()
            .map(|n| &n.name)
            .collect::<Vec<_>>(),
        vec![&renamed]
    );

    let root_dir = space.root_ref();
    let docs_dir = ResourceRef {
        domain: space.default_domain(),
        resource: ResourceId::from_bytes([0x21; 32]),
    };
    host.create_directory(op(3), docs_dir, PROFILE, &mut entropy)
        .unwrap();

    let (entry_id, initial_fact) = host
        .add_directory_entry(
            op(4),
            root_dir,
            EntryName::new("notes.md").unwrap(),
            docs_dir,
            &mut entropy,
        )
        .unwrap();
    let renamed_entry = host
        .rename_directory_entry(
            op(5),
            root_dir,
            entry_id,
            EntryName::new("spec.md").unwrap(),
            &mut entropy,
        )
        .unwrap();
    let removed_entry = host
        .remove_directory_entry(op(6), root_dir, entry_id, &mut entropy)
        .unwrap();
    assert_ne!(renamed_entry, removed_entry);

    let (restored_id, _) = host
        .restore_directory_entry(op(7), root_dir, entry_id, None, &mut entropy)
        .unwrap();
    assert_ne!(restored_id, entry_id);
    let listing = host.list_directory(root_dir).unwrap();
    let restored = listing
        .entries
        .iter()
        .find(|entry| entry.id == restored_id)
        .unwrap();
    assert_eq!(restored.names.len(), 1);
    assert_eq!(restored.names[0].name, EntryName::new("spec.md").unwrap());

    // Create two concurrent renames from the same DirectoryEditBasis on an entry.
    let (concurrent_id, created_fact) = host
        .add_directory_entry(
            op(8),
            root_dir,
            EntryName::new("base.txt").unwrap(),
            docs_dir,
            &mut entropy,
        )
        .unwrap();
    let tips_at_create = host.list_directory(root_dir).unwrap().tips;
    let shared_basis = DirectoryEditBasis {
        parents: CanonicalSet::new(vec![created_fact]),
        observed: CanonicalSet::new(vec![created_fact]),
    };
    assert!(
        tips_at_create.as_slice().contains(&initial_fact)
            || tips_at_create.as_slice().contains(&created_fact)
    );
    host.rename_directory_entry_at(
        op(9),
        root_dir,
        concurrent_id,
        EntryName::new("Alpha.txt").unwrap(),
        shared_basis.clone(),
        &mut entropy,
    )
    .unwrap();
    host.rename_directory_entry_at(
        op(10),
        root_dir,
        concurrent_id,
        EntryName::new("Beta.txt").unwrap(),
        shared_basis,
        &mut entropy,
    )
    .unwrap();
    let multi = host.list_directory(root_dir).unwrap();
    let multi_entry = multi
        .entries
        .iter()
        .find(|entry| entry.id == concurrent_id)
        .unwrap();
    assert_eq!(multi_entry.names.len(), 2);

    host.remove_directory_entry(op(11), root_dir, concurrent_id, &mut entropy)
        .unwrap();
    assert!(matches!(
        host.restore_directory_entry(op(12), root_dir, concurrent_id, None, &mut entropy),
        Err(ProductError::Intent(IntentError::Rule(
            RuleError::AmbiguousEntry
        )))
    ));
    let (chosen_id, _) = host
        .restore_directory_entry(
            op(13),
            root_dir,
            concurrent_id,
            Some(EntryName::new("Alpha.txt").unwrap()),
            &mut entropy,
        )
        .unwrap();

    // Move entry across directories with retry idempotency and conflict detection.
    let (moved_id, create_fact, remove_fact) = host
        .move_directory_entry(op(14), root_dir, chosen_id, docs_dir, None, &mut entropy)
        .unwrap();
    assert_eq!(
        host.move_directory_entry(op(14), root_dir, chosen_id, docs_dir, None, &mut entropy)
            .unwrap(),
        (moved_id, create_fact, remove_fact)
    );
    assert!(matches!(
        host.move_directory_entry(
            op(14),
            root_dir,
            chosen_id,
            docs_dir,
            Some(EntryName::new("renamed.txt").unwrap()),
            &mut entropy
        ),
        Err(ProductError::Intent(IntentError::OperationConflict))
    ));
    let docs_listing = host.list_directory(docs_dir).unwrap();
    assert!(
        docs_listing
            .entries
            .iter()
            .any(|entry| entry.id == moved_id)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn multi_chunk_file_lifecycle_edit_history_and_restore_audit() {
    let (mut host, _, _, _) = new_in_memory_host(2);
    let mut entropy = CounterEntropy::new(22);
    let space = SpaceId::from_bytes([0x30; 32]);
    host.create_space(
        op(20),
        space,
        PROFILE,
        EntryName::new("Media").unwrap(),
        &mut entropy,
    )
    .unwrap();
    let target = ResourceRef {
        domain: space.default_domain(),
        resource: ResourceId::from_bytes([0x31; 32]),
    };

    let size = 5 * 1024 * 1024;
    let mut v1_bytes = vec![0u8; size];
    for (idx, byte) in v1_bytes.iter_mut().enumerate() {
        *byte = (idx.wrapping_mul(31) ^ (idx >> 8)).to_le_bytes()[0];
    }
    let v1 = host
        .create_file(import_id(1), target, PROFILE, &v1_bytes, &mut entropy)
        .unwrap();
    assert_eq!(v1.total_length, size as u64);

    let full_v1 = host.read_file(target).unwrap();
    assert_eq!(full_v1.version, v1.version);
    assert_eq!(full_v1.bytes, v1_bytes);

    let boundary = 4 * 1024 * 1024;
    let cross_range = (boundary as u64 - 257)..(boundary as u64 + 513);
    let slice = host
        .read_file_range(target, v1.version, cross_range.clone())
        .unwrap();
    assert_eq!(
        slice,
        v1_bytes[usize::try_from(cross_range.start).unwrap()
            ..usize::try_from(cross_range.end).unwrap()]
    );

    let replacement = vec![0xab; 770];
    let v2 = host
        .edit_file_range(
            import_id(2),
            target,
            v1.version,
            cross_range.clone(),
            &replacement,
            &mut entropy,
        )
        .unwrap();
    assert_ne!(v2.version, v1.version);
    assert_eq!(v2.total_length, size as u64);
    let v2_root_object = host
        .with_session_and_objects(|session, _, caller| {
            let handle = session.kernel()?.open_file_read(
                caller,
                replica_kernel::FileReadRequest {
                    target,
                    version: v2.version.fact_id(),
                    proofs: &[],
                },
            )?;
            Ok(session
                .kernel()?
                .read_file_version(&handle)?
                .content
                .clone()
                .into_root()
                .binding()
                .object_id)
        })
        .unwrap();

    let mut expected_v2 = v1_bytes.clone();
    expected_v2
        [usize::try_from(cross_range.start).unwrap()..usize::try_from(cross_range.end).unwrap()]
        .copy_from_slice(&replacement);
    assert_eq!(host.read_file(target).unwrap().bytes, expected_v2);
    assert_eq!(
        host.read_file_version(target, v1.version).unwrap().bytes,
        v1_bytes
    );

    let v3 = host
        .restore_file_version(op(21), target, v1.version, &mut entropy)
        .unwrap();
    let history = host.list_file_history(target).unwrap();
    assert_eq!(history.current, Some(v3.version));
    assert_eq!(history.versions.len(), 3);
    assert_eq!(history.versions[0].version, v1.version);
    assert_eq!(history.versions[1].version, v2.version);
    assert_eq!(history.versions[2].version, v3.version);
    assert_eq!(history.versions[2].adopted_from, Some(v1.version.fact_id()));
    assert_eq!(host.read_file(target).unwrap().bytes, v1_bytes);

    // Delete v2's root manifest object and verify restoring v2 fails closed.
    host.objects_mut().remove(v2_root_object).unwrap();
    assert!(matches!(
        host.restore_file_version(op(22), target, v2.version, &mut entropy),
        Err(ProductError::Intent(IntentError::MissingFileObject(missing))) if missing == v2_root_object
    ));
    let history_after = host.list_file_history(target).unwrap();
    assert_eq!(history_after.current, Some(v3.version));
    assert_eq!(history_after.versions.len(), 3);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn isolated_file_sharing_grants_only_selected_version_and_revocation_rotates_keys() {
    let (mut alice, _, _, _) = new_in_memory_host(10);
    let (mut bob, _, _, _) = new_in_memory_host(20);
    let mut alice_entropy = CounterEntropy::new(100);
    let mut bob_entropy = CounterEntropy::new(200);

    let alice_subject = alice.status().subject.unwrap();
    let bob_subject = bob.status().subject.unwrap();

    // Exchange public UserGenesis identities out-of-band.
    let alice_genesis = match alice
        .host()
        .session()
        .unwrap()
        .local_control_evidence(replica_kernel::ControlEvidenceKey::User(
            alice_subject.user,
            alice
                .host()
                .session()
                .unwrap()
                .kernel()
                .unwrap()
                .identity(alice_subject.user)
                .unwrap()
                .current_control()
                .unwrap(),
        ))
        .unwrap()
        .unwrap()
    {
        ControlEvidence::UserGenesis(genesis) => genesis,
        other => panic!("unexpected evidence: {other:?}"),
    };
    let bob_genesis = match bob
        .host()
        .session()
        .unwrap()
        .local_control_evidence(replica_kernel::ControlEvidenceKey::User(
            bob_subject.user,
            bob.host()
                .session()
                .unwrap()
                .kernel()
                .unwrap()
                .identity(bob_subject.user)
                .unwrap()
                .current_control()
                .unwrap(),
        ))
        .unwrap()
        .unwrap()
    {
        ControlEvidence::UserGenesis(genesis) => genesis,
        other => panic!("unexpected evidence: {other:?}"),
    };
    alice
        .host_mut()
        .session_mut()
        .unwrap()
        .apply_control(
            ControlTransition::InitializeUser {
                genesis: bob_genesis,
                expected_user: bob_subject.user,
                expected_profile: IDENTITY_PROFILE,
            },
            &mut alice_entropy,
        )
        .unwrap();
    alice.reauthenticate_caller().unwrap();
    bob.host_mut()
        .session_mut()
        .unwrap()
        .apply_control(
            ControlTransition::InitializeUser {
                genesis: alice_genesis,
                expected_user: alice_subject.user,
                expected_profile: IDENTITY_PROFILE,
            },
            &mut bob_entropy,
        )
        .unwrap();
    bob.reauthenticate_caller().unwrap();

    // Alice creates her private Space and writes report v1 -> v2 plus private notes.
    let alice_space = SpaceId::from_bytes([0x40; 32]);
    alice
        .create_space(
            op(30),
            alice_space,
            PROFILE,
            EntryName::new("Private Vault").unwrap(),
            &mut alice_entropy,
        )
        .unwrap();
    let report = ResourceRef {
        domain: alice_space.default_domain(),
        resource: ResourceId::from_bytes([0x41; 32]),
    };
    let v1 = alice
        .create_file(
            import_id(10),
            report,
            PROFILE,
            b"draft v1 confidential",
            &mut alice_entropy,
        )
        .unwrap();
    let v2 = alice
        .save_file(
            import_id(11),
            report,
            v1.version,
            b"final shared v2",
            &mut alice_entropy,
        )
        .unwrap();
    let private_notes = ResourceRef {
        domain: alice_space.default_domain(),
        resource: ResourceId::from_bytes([0x42; 32]),
    };
    alice
        .create_file(
            import_id(12),
            private_notes,
            PROFILE,
            b"alice eyes only",
            &mut alice_entropy,
        )
        .unwrap();

    let isolated_domain = AccessDomainId::from_bytes([0x50; 32]);
    let shared_resource = ResourceId::from_bytes([0x51; 32]);
    let objects_before: BTreeSet<ObjectId> =
        alice.objects().bytes.borrow().keys().copied().collect();
    let recipients = BTreeMap::from([(bob_subject.user, Role::Viewer)]);
    let mount_target = Some((
        alice_space.root_ref(),
        EntryName::new("shared.txt").unwrap(),
    ));
    let receipt = alice
        .share_file_isolated(
            op(31),
            report,
            Some(v2.version),
            isolated_domain,
            shared_resource,
            PROFILE,
            recipients.clone(),
            mount_target.clone(),
            &mut alice_entropy,
        )
        .unwrap();
    assert_eq!(
        alice
            .share_file_isolated(
                op(31),
                report,
                Some(v2.version),
                isolated_domain,
                shared_resource,
                PROFILE,
                recipients,
                mount_target,
                &mut alice_entropy,
            )
            .unwrap(),
        receipt
    );

    // Verify Alice's new domain is qualified, sealed, and at phase 2 (SetMember -> 1, RotateSecret -> 2).
    let domain_summary = alice.domain_summary(isolated_domain).unwrap();
    assert_eq!(domain_summary.phase, 2);
    assert_eq!(
        domain_summary.members.get(&bob_subject.user),
        Some(&Role::Viewer)
    );
    assert_eq!(domain_summary.pending_seal_facts, 0);

    // Copy ONLY isolated_domain's controls, sealed fact, and newly created objects to Bob.
    sync_domain_to_peer(
        &alice,
        &mut bob,
        isolated_domain,
        &[receipt.target],
        &objects_before,
        &mut bob_entropy,
    );

    let read = bob.read_file(receipt.target).unwrap();
    assert_eq!(read.bytes, b"final shared v2");
    let shared_history = bob.list_file_history(receipt.target).unwrap();
    assert_eq!(shared_history.versions.len(), 1);
    assert_eq!(shared_history.versions[0].adopted_from, None);

    assert!(matches!(
        bob.domain_summary(alice_space.default_domain()),
        Err(ProductError::Rule(RuleError::NotAuthorized))
    ));
    assert!(matches!(
        bob.read_file(report),
        Err(ProductError::Rule(RuleError::NotAuthorized))
    ));

    // Alice revokes Bob from isolated_domain and writes a new version.
    let objects_before_revoke: BTreeSet<ObjectId> =
        alice.objects().bytes.borrow().keys().copied().collect();
    let updated_domain = alice
        .set_domain_member(
            op(32),
            isolated_domain,
            PROFILE,
            bob_subject.user,
            None,
            IntentNonce::from_bytes([0x60; 32]),
            IntentNonce::from_bytes([0x61; 32]),
            &mut alice_entropy,
        )
        .unwrap();
    assert_eq!(updated_domain.phase, 4);
    assert_eq!(
        updated_domain.members,
        BTreeMap::from([(alice_subject.user, Role::Owner)])
    );

    let v_after = alice
        .save_file(
            import_id(13),
            receipt.target,
            receipt.version,
            b"after bob removed",
            &mut alice_entropy,
        )
        .unwrap();

    // Sync revocation + rotation controls and post-revocation objects/facts to Bob.
    sync_domain_controls_only(&alice, &mut bob, isolated_domain, &mut bob_entropy);
    bob.with_session_and_objects(|session, objects, _| {
        for (id, obj) in alice.objects().bytes.borrow().iter() {
            if !objects_before_revoke.contains(id) {
                session.cache_object(objects, obj, &mut bob_entropy)?;
            }
        }
        Ok(())
    })
    .unwrap();
    let alice_session = alice.host().session().unwrap();
    let alice_head = alice_session
        .kernel()
        .unwrap()
        .authority(isolated_domain)
        .unwrap()
        .current_control()
        .unwrap();
    let alice_caller = alice.caller().unwrap();
    let new_fact = alice_session
        .kernel()
        .unwrap()
        .read_disclosable_resource_facts(
            alice_caller,
            receipt.target,
            alice_head,
            alice_head,
            &CanonicalSet::new(vec![v_after.version.fact_id()]),
        )
        .unwrap()
        .pop()
        .unwrap();
    assert!(matches!(
        bob.with_session_and_objects(|session, _, _| {
            Ok(session.retain_history_candidate(&new_fact, &mut bob_entropy)?)
        }),
        Err(ProductError::Intent(IntentError::UnknownPhaseSecret))
    ));
    bob.reauthenticate_caller().unwrap();

    assert!(matches!(
        bob.read_file(receipt.target),
        Err(ProductError::Rule(RuleError::NotAuthorized))
    ));
    assert!(matches!(
        bob.read_file_version(receipt.target, v_after.version),
        Err(ProductError::Rule(RuleError::NotAuthorized))
    ));
}

fn sync_domain_controls_only<
    R1: replica_kernel::repository::InstallationRepository,
    O1: ObjectRepository,
    R2: replica_kernel::repository::InstallationRepository,
    O2: ObjectRepository,
>(
    sender: &Host<R1, O1>,
    receiver: &mut Host<R2, O2>,
    domain: AccessDomainId,
    entropy: &mut impl EntropySource,
) {
    let s_session = sender.host().session().unwrap();
    let s_kernel = s_session.kernel().unwrap();
    let s_caller = sender.caller().unwrap();
    let head = s_kernel
        .authority(domain)
        .unwrap()
        .current_control()
        .unwrap();
    let evidence = s_session
        .local_control_evidence_closure([replica_kernel::ControlEvidenceKey::Domain(domain, head)])
        .unwrap()
        .unwrap();

    let mut pending_seals = Vec::new();
    {
        let r_session = receiver.host_mut().session_mut().unwrap();
        for item in evidence {
            match item {
                ControlEvidence::UserGenesis(genesis) => {
                    if r_session.kernel().unwrap().identity(genesis.user).is_err() {
                        let expected_user = genesis.user;
                        r_session
                            .apply_control(
                                ControlTransition::InitializeUser {
                                    genesis,
                                    expected_user,
                                    expected_profile: IDENTITY_PROFILE,
                                },
                                entropy,
                            )
                            .unwrap();
                    }
                }
                ControlEvidence::DomainGenesis(genesis) => {
                    if r_session
                        .kernel()
                        .unwrap()
                        .authority(genesis.domain)
                        .is_err()
                    {
                        r_session
                            .apply_control(ControlTransition::CreateDomain(genesis), entropy)
                            .unwrap();
                    }
                }
                ControlEvidence::DomainControl(record) => {
                    let id = protocol_types::DomainControlId::from_object_id(record.object_id());
                    let needs_observe = r_session
                        .local_control_evidence(replica_kernel::ControlEvidenceKey::Domain(
                            domain, id,
                        ))
                        .unwrap()
                        .is_none();
                    if needs_observe {
                        r_session
                            .apply_control(ControlTransition::ObserveDomain(record), entropy)
                            .unwrap();
                    }
                    if r_session
                        .kernel()
                        .unwrap()
                        .authority(domain)
                        .unwrap()
                        .status()
                        == ControlStatus::WaitingSeal
                    {
                        let index = s_session
                            .local_history_seal_index(domain, id)
                            .unwrap()
                            .unwrap();
                        if index.claims().is_empty() {
                            r_session
                                .finish_domain(domain, id, &index, entropy)
                                .unwrap();
                        } else {
                            pending_seals.push((id, index));
                        }
                    }
                }
                _ => {}
            }
        }
    }

    // Pass 1: cache phase secrets (works even while WaitingSeal).
    receiver.reauthenticate_caller().unwrap();
    let _ = receiver.with_session_and_objects(|session, _, caller| {
        Ok(session.reconcile_domain_materials(caller, domain, entropy)?)
    });

    if !pending_seals.is_empty() {
        let r_session = receiver.host_mut().session_mut().unwrap();
        for (id, index) in pending_seals {
            for (&resource, fact_ids) in index.claims() {
                let facts = s_kernel
                    .read_disclosable_resource_facts(
                        s_caller,
                        ResourceRef { domain, resource },
                        id,
                        head,
                        fact_ids,
                    )
                    .unwrap();
                for fact in facts {
                    r_session.retain_history_candidate(&fact, entropy).unwrap();
                }
            }
            r_session
                .finish_domain(domain, id, &index, entropy)
                .unwrap();
        }
        receiver.reauthenticate_caller().unwrap();
        // Pass 2: cache DomainIndexKey once membership is admitted.
        let _ = receiver.with_session_and_objects(|session, _, caller| {
            Ok(session.reconcile_domain_materials(caller, domain, entropy)?)
        });
    }
}

fn sync_domain_to_peer(
    sender: &Host<model::ModelRepository, TestObjects>,
    receiver: &mut Host<model::ModelRepository, TestObjects>,
    domain: AccessDomainId,
    resources: &[ResourceRef],
    exclude_objects: &BTreeSet<ObjectId>,
    entropy: &mut impl EntropySource,
) {
    sync_domain_controls_only(sender, receiver, domain, entropy);
    let s_session = sender.host().session().unwrap();
    let s_kernel = s_session.kernel().unwrap();
    let s_caller = sender.caller().unwrap();
    let head = s_kernel
        .authority(domain)
        .unwrap()
        .current_control()
        .unwrap();
    for target in resources {
        let handle = s_kernel
            .open_read(s_caller, target.domain, target.resource, &[])
            .unwrap();
        let history = s_kernel.file_history(&handle).unwrap();
        let facts = s_kernel
            .read_disclosable_resource_facts(
                s_caller,
                *target,
                head,
                head,
                &CanonicalSet::new(history.versions().to_vec()),
            )
            .unwrap();
        let r_session = receiver.host_mut().session_mut().unwrap();
        for fact in facts {
            r_session.retain_history_candidate(&fact, entropy).unwrap();
        }
    }
    receiver.reauthenticate_caller().unwrap();
    receiver
        .with_session_and_objects(|session, objects, _| {
            for (id, obj) in sender.objects().bytes.borrow().iter() {
                if !exclude_objects.contains(id) {
                    session.cache_object(objects, obj, entropy)?;
                }
            }
            Ok(())
        })
        .unwrap();
    receiver
        .with_session_and_objects(|session, _, caller| {
            Ok(session.reconcile_domain_materials(caller, domain, entropy)?)
        })
        .unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cold_recovery_resolves_forked_identity_on_blank_installation() {
    let model = Rc::new(Model::default());
    let mut keys = KeyHost::default();
    let mut entropy = CounterEntropy::new(300);
    let mut host = Host::create_blank_installation(
        model.repository(),
        |store| {
            Ok(TestObjects {
                namespace: Some(store),
                ..Default::default()
            })
        },
        &mut keys,
        USER,
        &mut entropy,
    )
    .unwrap();

    let alice = Actor::new(40);
    host.host_mut()
        .session_mut()
        .unwrap()
        .apply_control(
            ControlTransition::InitializeUser {
                genesis: Box::new(alice.genesis.clone()),
                expected_user: alice.subject.user,
                expected_profile: IDENTITY_PROFILE,
            },
            &mut entropy,
        )
        .unwrap();

    let reference = protocol_types::DeviceRef {
        subject: alice.subject,
        control: alice.genesis.id(),
    };
    let mut heads = Vec::new();
    for (idx, tag) in [(0u8, 0x71u8), (1u8, 0x72u8)] {
        let mut dev_entropy = CounterEntropy::new(400 + u64::from(idx));
        let new_device = DeviceSigningKey::generate(&mut dev_entropy).unwrap();
        let reg = DeviceRegistration::sign(
            alice.subject.user,
            EndpointId::from_bytes([tag; 32]),
            alice.receiving.public_key(),
            &new_device,
        )
        .unwrap();
        let next_manager = ManagementSigningKey::generate(
            ControlScope::User(alice.subject.user),
            &mut dev_entropy,
        )
        .unwrap();
        let record = ControlRecord::sign(
            SignedRequest::sign(
                Request {
                    scope: ControlScope::User(alice.subject.user),
                    predecessor: alice.genesis.id(),
                    term: 0,
                    requester: reference,
                    nonce: IntentNonce::from_bytes([tag; 32]),
                    action: DeviceChanges {
                        enroll: vec![reg],
                        retire: CanonicalSet::new(Vec::new()),
                        next_manager: Some(
                            Appointment::new(1, alice.subject, &next_manager).unwrap(),
                        ),
                    },
                },
                &alice.device,
            )
            .unwrap(),
            reference,
            &alice.manager,
        )
        .unwrap();
        let head_id = protocol_types::UserControlId::from_object_id(record.object_id());
        heads.push(head_id);
        host.host_mut()
            .session_mut()
            .unwrap()
            .apply_control(
                ControlTransition::ObserveUser(Box::new(record)),
                &mut entropy,
            )
            .unwrap();
    }

    assert_eq!(
        host.host()
            .session()
            .unwrap()
            .kernel()
            .unwrap()
            .identity(alice.subject.user)
            .unwrap()
            .status(),
        ControlStatus::Fork
    );
    let recovery_endpoint = EndpointId::from_bytes([0x88; 32]);
    assert!(matches!(
        host.complete_cold_recovery(
            &alice.root,
            alice.subject.user,
            recovery_endpoint,
            &mut entropy
        ),
        Err(ProductError::InvalidInput)
    ));

    let subject = host
        .complete_cold_recovery_at(
            &alice.root,
            alice.subject.user,
            Some(heads[0]),
            recovery_endpoint,
            &mut entropy,
        )
        .unwrap();
    assert_eq!(subject.user, alice.subject.user);
    assert_eq!(
        host.host()
            .session()
            .unwrap()
            .kernel()
            .unwrap()
            .identity(alice.subject.user)
            .unwrap()
            .status(),
        ControlStatus::Ready
    );

    let space = SpaceId::from_bytes([0x89; 32]);
    let summary = host
        .create_space(
            op(40),
            space,
            PROFILE,
            EntryName::new("Recovered Space").unwrap(),
            &mut entropy,
        )
        .unwrap();
    assert_eq!(summary.owner, alice.subject.user);
}

#[cfg(target_os = "linux")]
#[test]
fn sqlite_and_file_objects_reopen_locked_and_preserve_spaces_and_files() {
    use local_repository::{FileObjectRepository, SqliteRepository};
    use peer_workflows::{HostError, HostLockState};
    use replica_kernel::Subject;
    use support::durable::Scratch;

    let scratch = Scratch::new("product-reopen");
    let db_path = scratch.0.join("installation.sqlite");
    let objects_dir = scratch.0.join("objects");

    let mut keys = KeyHost::default();
    let mut cards = CardHost::default();
    let mut entropy = CounterEntropy::new(500);

    let space = SpaceId::from_bytes([0x90; 32]);
    let file_target = ResourceRef {
        domain: space.default_domain(),
        resource: ResourceId::from_bytes([0x91; 32]),
    };
    let subject: Subject;
    {
        let mut host = Host::create_installation(
            SqliteRepository::discover(&db_path)
                .unwrap()
                .into_repository(),
            |store| FileObjectRepository::create(&objects_dir, store),
            &mut keys,
            &mut cards,
            setup_request(50),
            EndpointId::from_bytes([0x50; 32]),
            USER,
            &mut entropy,
        )
        .unwrap();
        subject = host.status().subject.unwrap();
        host.create_space(
            op(50),
            space,
            PROFILE,
            EntryName::new("Durable Space").unwrap(),
            &mut entropy,
        )
        .unwrap();
        host.create_file(
            import_id(50),
            file_target,
            PROFILE,
            b"persisted across restart",
            &mut entropy,
        )
        .unwrap();
        assert!(matches!(
            host.put_local_app_record(
                protocol_types::local::LocalRecordPurpose::StoreCheck,
                b"bad",
                b"1",
                &mut entropy
            ),
            Err(ProductError::InvalidInput)
        ));
        host.put_local_app_record(
            protocol_types::local::LocalRecordPurpose::AppVarEntry,
            b"space/app/k1",
            b"v1",
            &mut entropy,
        )
        .unwrap();
        host.put_local_app_record(
            protocol_types::local::LocalRecordPurpose::AppVarEntry,
            b"space/app/k2",
            b"v2",
            &mut entropy,
        )
        .unwrap();
        host.delete_local_app_record(
            protocol_types::local::LocalRecordPurpose::AppVarEntry,
            b"space/app/k2",
            &mut entropy,
        )
        .unwrap();
    }

    let mut reopened = Host::open_existing(
        SqliteRepository::discover(&db_path)
            .unwrap()
            .into_repository(),
        |_| FileObjectRepository::open(&objects_dir),
        &mut keys,
        USER,
        &mut entropy,
    )
    .unwrap();
    assert_eq!(reopened.lock_state(), HostLockState::Locked);
    assert!(matches!(
        reopened.list_spaces(),
        Err(ProductError::Host(HostError::Locked))
    ));

    assert_eq!(
        reopened
            .unlock(subject, &mut keys, USER, &mut entropy)
            .unwrap(),
        subject
    );
    assert_eq!(reopened.lock_state(), HostLockState::Unlocked);
    let spaces = reopened.list_spaces().unwrap();
    assert_eq!(spaces.len(), 1);
    assert_eq!(spaces[0].space, space);
    assert_eq!(
        reopened.read_file(file_target).unwrap().bytes,
        b"persisted across restart"
    );
    assert_eq!(
        reopened
            .get_local_app_record(
                protocol_types::local::LocalRecordPurpose::AppVarEntry,
                b"space/app/k1"
            )
            .unwrap(),
        Some(b"v1".to_vec())
    );
    assert_eq!(
        reopened
            .get_local_app_record(
                protocol_types::local::LocalRecordPurpose::AppVarEntry,
                b"space/app/k2"
            )
            .unwrap(),
        None
    );
    reopened
        .put_local_app_record(
            protocol_types::local::LocalRecordPurpose::AppVarEntry,
            b"space/app/k2",
            b"v2-revived",
            &mut entropy,
        )
        .unwrap();
    assert_eq!(
        reopened
            .get_local_app_record(
                protocol_types::local::LocalRecordPurpose::AppVarEntry,
                b"space/app/k2"
            )
            .unwrap(),
        Some(b"v2-revived".to_vec())
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn write_policy_inheritance_restore_and_listing_metadata() {
    let (mut host, _, _, _) = new_in_memory_host(71);
    let alice = host.status().subject.unwrap().user;
    let mut entropy = CounterEntropy::new(710);
    let space = SpaceId::from_bytes([0x61; 32]);

    host.create_space(
        op(1),
        space,
        PROFILE,
        EntryName::new("Policy Space").unwrap(),
        &mut entropy,
    )
    .unwrap();

    let root_listing = host.list_directory(space.root_ref()).unwrap();
    assert_eq!(
        root_listing.write_policy,
        protocol_types::ResourceWritePolicy::DomainEditors
    );
    assert_eq!(root_listing.creator, Some(alice));

    let author_dir = ResourceRef {
        domain: space.default_domain(),
        resource: ResourceId::from_bytes([0x62; 32]),
    };
    host.create_mounted_directory_with_policy(
        op(2),
        op(3),
        space.root_ref(),
        EntryName::new("notes").unwrap(),
        author_dir,
        PROFILE,
        Some(protocol_types::ResourceWritePolicy::AuthorOnly),
        &mut entropy,
    )
    .unwrap();

    let nested_dir = ResourceRef {
        domain: space.default_domain(),
        resource: ResourceId::from_bytes([0x63; 32]),
    };
    host.create_mounted_directory_with_policy(
        op(4),
        op(5),
        author_dir,
        EntryName::new("nested").unwrap(),
        nested_dir,
        PROFILE,
        None,
        &mut entropy,
    )
    .unwrap();

    let managers_dir = ResourceRef {
        domain: space.default_domain(),
        resource: ResourceId::from_bytes([0x64; 32]),
    };
    host.create_mounted_directory_with_policy(
        op(6),
        op(7),
        space.root_ref(),
        EntryName::new("apps").unwrap(),
        managers_dir,
        PROFILE,
        Some(protocol_types::ResourceWritePolicy::ManagersOnly),
        &mut entropy,
    )
    .unwrap();

    let root_listing = host.list_directory(space.root_ref()).unwrap();
    let notes_entry = root_listing
        .entries
        .iter()
        .find(|entry| entry.names.iter().any(|n| n.name.as_str() == "notes"))
        .unwrap();
    assert_eq!(
        notes_entry.write_policy,
        Some(protocol_types::ResourceWritePolicy::AuthorOnly)
    );
    assert_eq!(notes_entry.creator, alice);

    let apps_entry = root_listing
        .entries
        .iter()
        .find(|entry| entry.names.iter().any(|n| n.name.as_str() == "apps"))
        .unwrap();
    assert_eq!(
        apps_entry.write_policy,
        Some(protocol_types::ResourceWritePolicy::ManagersOnly)
    );
    assert_eq!(apps_entry.creator, alice);

    let nested_listing = host.list_directory(nested_dir).unwrap();
    assert_eq!(
        nested_listing.write_policy,
        protocol_types::ResourceWritePolicy::AuthorOnly
    );
    assert_eq!(nested_listing.creator, Some(alice));

    let doc = ResourceRef {
        domain: space.default_domain(),
        resource: ResourceId::from_bytes([0x65; 32]),
    };
    let (v1, _, _) = host
        .create_mounted_file_with_policy(
            import_id(1),
            op(8),
            nested_dir,
            EntryName::new("draft.txt").unwrap(),
            doc,
            PROFILE,
            None,
            b"v1",
            &mut entropy,
        )
        .unwrap();
    let v2 = host
        .save_file(import_id(2), doc, v1.version, b"v2", &mut entropy)
        .unwrap();
    let v3 = host
        .restore_file_version(op(9), doc, v1.version, &mut entropy)
        .unwrap();
    let history = host.list_file_history(doc).unwrap();
    assert_eq!(history.versions.len(), 3);
    assert_eq!(history.versions[2].version, v3.version);
    assert_eq!(history.versions[2].adopted_from, Some(v1.version.fact_id()));
    assert_eq!(host.read_file(doc).unwrap().bytes, b"v1");
    let _ = v2;

    let nested_after = host.list_directory(nested_dir).unwrap();
    let doc_entry = nested_after
        .entries
        .iter()
        .find(|entry| entry.names.iter().any(|n| n.name.as_str() == "draft.txt"))
        .unwrap();
    assert_eq!(
        doc_entry.write_policy,
        Some(protocol_types::ResourceWritePolicy::AuthorOnly)
    );
    assert_eq!(doc_entry.creator, alice);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn personal_space_is_idempotent_and_rejects_external_invites() {
    let (mut host, _, _, _) = new_in_memory_host(72);
    let alice = host.status().subject.unwrap().user;
    let bob = protocol_types::UserId::from_bytes([0x77; 32]);
    let mut entropy = CounterEntropy::new(720);

    let first = host
        .ensure_personal_space(PROFILE, EntryName::new("Personal").unwrap(), &mut entropy)
        .unwrap();
    assert!(first.is_personal);
    assert_eq!(first.space, SpaceId::personal(alice));

    let second = host
        .ensure_personal_space(PROFILE, EntryName::new("Renamed").unwrap(), &mut entropy)
        .unwrap();
    assert_eq!(second.space, first.space);
    assert!(second.is_personal);

    let invite_space = host.create_space_invitation(
        PROFILE,
        first.space,
        Role::Editor,
        true,
        replica_kernel::GrantAudience::Open { max_uses: Some(1) },
        None,
        EndpointId::from_bytes([0x88; 32]),
        &mut entropy,
    );
    assert!(matches!(
        invite_space,
        Err(ProductError::Rule(RuleError::NotAuthorized))
    ));

    let invite_domain = host.create_domain_invitation(
        PROFILE,
        first.default_domain,
        Role::Editor,
        true,
        replica_kernel::GrantAudience::Targeted(bob),
        None,
        EndpointId::from_bytes([0x88; 32]),
        &mut entropy,
    );
    assert!(matches!(
        invite_domain,
        Err(ProductError::Rule(RuleError::NotAuthorized))
    ));

    let admit = host.propose_domain_member(
        op(55),
        first.default_domain,
        PROFILE,
        bob,
        Some(Role::Editor),
        true,
        IntentNonce::from_bytes([0x55; 32]),
        &mut entropy,
    );
    assert!(matches!(
        admit,
        Err(ProductError::Rule(RuleError::NotAuthorized))
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn atomic_file_fast_path_handles_empty_small_multi_chunk_merge_and_reopen() {
    let (mut host, model, mut keys, _cards) = new_in_memory_host(91);
    let subject = host.status().subject.unwrap();
    let shared_objects = host.objects().clone();
    let mut entropy = CounterEntropy::new(9100);
    let space = SpaceId::from_bytes([0x91; 32]);
    let summary = host
        .create_space(
            op(1),
            space,
            PROFILE,
            EntryName::new("FastPath").unwrap(),
            &mut entropy,
        )
        .unwrap();
    let domain = summary.default_domain;
    let root = summary.space.root_ref();

    // 1. 0-byte empty mounted file
    let empty_target = ResourceRef {
        domain,
        resource: ResourceId::from_bytes([0xa1; 32]),
    };
    let (empty_rec, _, _) = host
        .create_mounted_file(
            import_id(1),
            op(2),
            root,
            EntryName::new("empty.bin").unwrap(),
            empty_target,
            PROFILE,
            b"",
            &mut entropy,
        )
        .unwrap();
    assert_eq!(empty_rec.total_length, 0);
    assert!(host.read_file(empty_target).unwrap().bytes.is_empty());

    // 2. Small 4 KiB file + branched save + multi-parent merge
    let small_target = ResourceRef {
        domain,
        resource: ResourceId::from_bytes([0xa2; 32]),
    };
    let small_v1 = vec![0x11_u8; 4096];
    let r1 = host
        .create_file(import_id(2), small_target, PROFILE, &small_v1, &mut entropy)
        .unwrap();
    let branch_a = vec![0x22_u8; 2048];
    let ra = host
        .save_file(
            import_id(3),
            small_target,
            r1.version,
            &branch_a,
            &mut entropy,
        )
        .unwrap();
    let branch_b = vec![0x33_u8; 2049];
    let rb = host
        .save_file(
            import_id(4),
            small_target,
            r1.version,
            &branch_b,
            &mut entropy,
        )
        .unwrap();
    let merged = b"merged-atomic-body".to_vec();
    let rm = host
        .merge_file(
            import_id(5),
            small_target,
            vec![ra.version, rb.version],
            &merged,
            &mut entropy,
        )
        .unwrap();
    assert_eq!(rm.total_length, merged.len() as u64);
    assert_eq!(host.read_file(small_target).unwrap().bytes, merged);

    // 3. Multi-chunk (>1 MiB) mounted file
    let large_len = 1024 * 1024 + 777;
    let large_bytes: Vec<u8> = (0..large_len)
        .map(|i: usize| (i.wrapping_mul(17) ^ (i >> 7)).to_le_bytes()[0])
        .collect();
    let large_target = ResourceRef {
        domain,
        resource: ResourceId::from_bytes([0xa3; 32]),
    };
    let (large_rec, _, _) = host
        .create_mounted_file(
            import_id(6),
            op(3),
            root,
            EntryName::new("large.bin").unwrap(),
            large_target,
            PROFILE,
            &large_bytes,
            &mut entropy,
        )
        .unwrap();
    assert_eq!(large_rec.total_length, large_len as u64);
    assert_eq!(host.read_file(large_target).unwrap().bytes, large_bytes);

    drop(host);
    let mut reopened = Host::open_existing(
        model.repository(),
        |_| Ok(shared_objects.clone()),
        &mut keys,
        USER,
        &mut entropy,
    )
    .unwrap();
    reopened
        .unlock(subject, &mut keys, USER, &mut entropy)
        .unwrap();
    assert!(reopened.read_file(empty_target).unwrap().bytes.is_empty());
    assert_eq!(reopened.read_file(small_target).unwrap().bytes, merged);
    assert_eq!(reopened.read_file(large_target).unwrap().bytes, large_bytes);
    assert_eq!(reopened.list_directory(root).unwrap().entries.len(), 2);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn atomic_file_fast_path_is_idempotent_conflict_safe_and_publishes_zero_objects_on_rejection() {
    let (mut host, _model, _keys, _cards) = new_in_memory_host(92);
    let mut entropy = CounterEntropy::new(9200);
    let space = SpaceId::from_bytes([0x92; 32]);
    let summary = host
        .create_space(
            op(1),
            space,
            PROFILE,
            EntryName::new("RetrySpace").unwrap(),
            &mut entropy,
        )
        .unwrap();
    let domain = summary.default_domain;
    let root = summary.space.root_ref();

    let mounted_target = ResourceRef {
        domain,
        resource: ResourceId::from_bytes([0xb1; 32]),
    };
    let first = host
        .create_mounted_file(
            import_id(1),
            op(2),
            root,
            EntryName::new("doc.txt").unwrap(),
            mounted_target,
            PROFILE,
            b"initial-doc",
            &mut entropy,
        )
        .unwrap();
    let retried = host
        .create_mounted_file(
            import_id(1),
            op(2),
            root,
            EntryName::new("doc.txt").unwrap(),
            mounted_target,
            PROFILE,
            b"initial-doc",
            &mut entropy,
        )
        .unwrap();
    assert_eq!(first, retried);

    // Retrying with mismatched byte length must fail as OperationConflict.
    assert!(matches!(
        host.create_mounted_file(
            import_id(1),
            op(2),
            root,
            EntryName::new("doc.txt").unwrap(),
            mounted_target,
            PROFILE,
            b"different-length",
            &mut entropy,
        ),
        Err(ProductError::Intent(IntentError::OperationConflict))
    ));

    let standalone = ResourceRef {
        domain,
        resource: ResourceId::from_bytes([0xb2; 32]),
    };
    let r1 = host
        .create_file(import_id(2), standalone, PROFILE, b"alpha", &mut entropy)
        .unwrap();
    let r1_retry = host
        .create_file(import_id(2), standalone, PROFILE, b"alpha", &mut entropy)
        .unwrap();
    assert_eq!(r1, r1_retry);
    assert!(matches!(
        host.create_file(
            import_id(2),
            standalone,
            PROFILE,
            b"alpha-longer",
            &mut entropy,
        ),
        Err(ProductError::Intent(IntentError::OperationConflict))
    ));

    // Rejected write (unknown base version) must publish zero objects into ObjectRepository.
    let objects_before = host.objects().bytes.borrow().len();
    let bogus_base = protocol_types::FileVersionId::from_fact_id(
        protocol_types::FactId::from_object_id(ObjectId::from_bytes([0xee; 32])),
    );
    assert!(
        host.save_file(
            import_id(3),
            standalone,
            bogus_base,
            &vec![0xaa_u8; 8192],
            &mut entropy,
        )
        .is_err()
    );
    assert_eq!(host.objects().bytes.borrow().len(), objects_before);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn presealed_file_write_rejects_wrong_domain_index_key_and_mismatched_bytes() {
    use peer_workflows::product::seal_whole_file;
    use protocol_crypto::DomainIndexKey;

    let (mut host, _, _, _) = new_in_memory_host(77);
    let mut entropy = CounterEntropy::new(777);
    let space = SpaceId::from_bytes([0x77; 32]);
    let summary = host
        .create_space(
            op(1),
            space,
            PROFILE,
            EntryName::new("PresealSec").unwrap(),
            &mut entropy,
        )
        .unwrap();
    let domain = summary.default_domain;

    // Case 1: SealedWholeFile produced with a wrong DomainIndexKey (same domain & length)
    // must NOT be committed as an unreadable/corrupt version.
    let target_wrong_key = ResourceRef {
        domain,
        resource: ResourceId::from_bytes([0x78; 32]),
    };
    let payload_a = vec![0x41_u8; 32 * 1024];
    let wrong_index = DomainIndexKey::generate(domain, &mut entropy).unwrap();
    let wrong_presealed = seal_whole_file(domain, &wrong_index, &payload_a, &mut entropy).unwrap();
    let objects_before = host.objects().bytes.borrow().len();
    let res_wrong_key = host.create_file_presealed(
        import_id(10),
        target_wrong_key,
        PROFILE,
        &payload_a,
        Some(wrong_presealed),
        &mut entropy,
    );
    assert!(
        matches!(res_wrong_key, Err(ProductError::InvalidInput)),
        "create_file_presealed must fail closed on wrong DomainIndexKey, got {res_wrong_key:?}"
    );
    assert_eq!(host.objects().bytes.borrow().len(), objects_before);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn presealed_file_write_rejects_same_length_mismatched_bytes() {
    use peer_workflows::product::seal_whole_file;

    let (mut host, _, _, _) = new_in_memory_host(78);
    let mut entropy = CounterEntropy::new(778);
    let space = SpaceId::from_bytes([0x78; 32]);
    let summary = host
        .create_space(
            op(1),
            space,
            PROFILE,
            EntryName::new("PresealMismatch").unwrap(),
            &mut entropy,
        )
        .unwrap();
    let domain = summary.default_domain;

    let target_mismatch = ResourceRef {
        domain,
        resource: ResourceId::from_bytes([0x79; 32]),
    };
    let real_index = host.load_domain_index_key(domain).unwrap();
    let payload_a = vec![0x41_u8; 32 * 1024];
    let payload_b = vec![0x42_u8; 32 * 1024];
    let sealed_a = seal_whole_file(domain, &real_index, &payload_a, &mut entropy).unwrap();
    let objects_before = host.objects().bytes.borrow().len();
    let res_mismatch = host.create_file_presealed(
        import_id(11),
        target_mismatch,
        PROFILE,
        &payload_b,
        Some(sealed_a),
        &mut entropy,
    );
    assert!(
        matches!(res_mismatch, Err(ProductError::InvalidInput)),
        "create_file_presealed must fail closed on mismatched plaintext bytes, got {res_mismatch:?}"
    );
    assert_eq!(host.objects().bytes.borrow().len(), objects_before);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn local_app_records_offload_large_and_pkg_payloads_to_object_repository() {
    use protocol_types::local::LocalRecordPurpose;

    let (mut host, _, _, _) = new_in_memory_host(79);
    let mut entropy = CounterEntropy::new(779);

    let objects_before = host.objects().bytes.borrow().len();

    // Small registry/metadata records stay inline (zero external objects added).
    let reg_key = b"noosalt-localfs-v1:entry:/apps/registry.json";
    host.put_local_app_record(
        LocalRecordPurpose::LocalFsEntry,
        reg_key,
        br#"{"schema_version":1,"packages":[]}"#,
        &mut entropy,
    )
    .unwrap();
    assert_eq!(host.objects().bytes.borrow().len(), objects_before);
    assert_eq!(
        host.get_local_app_record(LocalRecordPurpose::LocalFsEntry, reg_key)
            .unwrap()
            .as_deref(),
        Some(&br#"{"schema_version":1,"packages":[]}"#[..])
    );

    // Large AppVar (> 4 KiB) offloads to ObjectRepository.
    let big_payload = vec![0x5a_u8; 8192];
    host.put_local_app_record(
        LocalRecordPurpose::AppVarEntry,
        b"space/app/big",
        &big_payload,
        &mut entropy,
    )
    .unwrap();
    assert_eq!(host.objects().bytes.borrow().len(), objects_before + 1);
    assert_eq!(
        host.get_local_app_record(LocalRecordPurpose::AppVarEntry, b"space/app/big")
            .unwrap(),
        Some(big_payload)
    );

    // Installed Space package payload (/apps/pkg/*) always offloads even when small.
    let pkg_key = b"noosalt-localfs-v1:entry:/apps/pkg/aa/u.test.pkg/index.html";
    host.put_local_app_record(
        LocalRecordPurpose::LocalFsEntry,
        pkg_key,
        b"<h1>Pkg V1</h1>",
        &mut entropy,
    )
    .unwrap();
    assert_eq!(host.objects().bytes.borrow().len(), objects_before + 2);
    assert_eq!(
        host.get_local_app_record(LocalRecordPurpose::LocalFsEntry, pkg_key)
            .unwrap()
            .as_deref(),
        Some(&b"<h1>Pkg V1</h1>"[..])
    );

    // Overwriting an external record removes its superseded ObjectId cleanly.
    host.put_local_app_record(
        LocalRecordPurpose::LocalFsEntry,
        pkg_key,
        b"<h1>Pkg V2</h1>",
        &mut entropy,
    )
    .unwrap();
    assert_eq!(host.objects().bytes.borrow().len(), objects_before + 2);
    assert_eq!(
        host.get_local_app_record(LocalRecordPurpose::LocalFsEntry, pkg_key)
            .unwrap()
            .as_deref(),
        Some(&b"<h1>Pkg V2</h1>"[..])
    );

    // Shrinking a large external AppVar back to inline removes the external ObjectId.
    host.put_local_app_record(
        LocalRecordPurpose::AppVarEntry,
        b"space/app/big",
        b"small",
        &mut entropy,
    )
    .unwrap();
    assert_eq!(host.objects().bytes.borrow().len(), objects_before + 1);
    assert_eq!(
        host.get_local_app_record(LocalRecordPurpose::AppVarEntry, b"space/app/big")
            .unwrap()
            .as_deref(),
        Some(&b"small"[..])
    );

    // Tombstoning an external record removes its ObjectId and returns None.
    host.delete_local_app_record(LocalRecordPurpose::LocalFsEntry, pkg_key, &mut entropy)
        .unwrap();
    assert_eq!(host.objects().bytes.borrow().len(), objects_before);
    assert_eq!(
        host.get_local_app_record(LocalRecordPurpose::LocalFsEntry, pkg_key)
            .unwrap(),
        None
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn blind_outbox_enforces_batch_limits_and_sticky_custody() {
    use peer_workflows::{
        LocalBlindOutboxEntryV1, LocalBlindOutboxPayloadV1, LocalInviteDeliveryStateV1,
        MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS, blind_outbox_invite_batch_entry_id,
    };
    use protocol_types::conversation::{ConversationInvitePayloadV1, ConversationKind};
    use protocol_types::{DomainControlId, ObjectId, UserId};

    let (mut host, _, _, _) = new_in_memory_host(81);
    let mut entropy = CounterEntropy::new(8100);
    let local = host.status().subject.unwrap();
    let space = SpaceId::from_bytes([0x81; 32]);
    let parent_summary = host
        .create_space(
            op(1),
            space,
            PROFILE,
            EntryName::new("OutboxSpace").unwrap(),
            &mut entropy,
        )
        .unwrap();
    let parent_domain = parent_summary.default_domain;
    let (bob_host, _, _, _) = new_in_memory_host(80);
    let peer = bob_host.status().subject.unwrap().user;
    let bob_genesis = match bob_host
        .host()
        .session()
        .unwrap()
        .local_control_evidence(replica_kernel::ControlEvidenceKey::User(
            peer,
            bob_host
                .host()
                .session()
                .unwrap()
                .kernel()
                .unwrap()
                .identity(peer)
                .unwrap()
                .current_control()
                .unwrap(),
        ))
        .unwrap()
        .unwrap()
    {
        ControlEvidence::UserGenesis(genesis) => genesis,
        other => panic!("unexpected evidence: {other:?}"),
    };
    host.host_mut()
        .session_mut()
        .unwrap()
        .apply_control(
            ControlTransition::InitializeUser {
                genesis: bob_genesis,
                expected_user: peer,
                expected_profile: IDENTITY_PROFILE,
            },
            &mut entropy,
        )
        .unwrap();
    host.reauthenticate_caller().unwrap();
    host.set_domain_member(
        op(2),
        parent_domain,
        PROFILE,
        peer,
        Some(Role::Editor),
        IntentNonce::from_bytes([0x11; 32]),
        IntentNonce::from_bytes([0x12; 32]),
        &mut entropy,
    )
    .unwrap();
    let conv_domain = AccessDomainId::from_bytes([0x82; 32]);
    let (_link, _) = host
        .create_private_conversation_payload(
            op(3),
            space,
            ConversationKind::Dm,
            None,
            vec![peer],
            conv_domain,
            ResourceId::from_bytes([0x85; 32]),
            ResourceId::from_bytes([0x86; 32]),
            ResourceId::from_bytes([0x87; 32]),
            PROFILE,
            Vec::new(),
            1000,
            &mut entropy,
        )
        .unwrap();

    let make_invite = || ConversationInvitePayloadV1 {
        parent_space: space,
        parent_domain,
        conversation_domain: conv_domain,
        conversation_genesis: DomainControlId::from_object_id(ObjectId::from_bytes([0x84; 32])),
        root_directory: ResourceId::from_bytes([0x85; 32]),
        messages_log: ResourceId::from_bytes([0x86; 32]),
        attachments_directory: ResourceId::from_bytes([0x87; 32]),
        kind: ConversationKind::PrivateGroup,
        title: Some("Large Group".to_owned()),
        dm_peer: None,
        bootstrap_bucket_key: [0x88; 32],
        bootstrap_key_epoch: 1,
        inviter: local,
        entrypoints: Vec::new(),
    };

    // F5: An oversized (>256) recipient list in a single outbox entry must fail BEFORE commit.
    let oversized_recipients: Vec<UserId> = (0..=(MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS))
        .map(|i| {
            let mut b = [0_u8; 32];
            b[..4].copy_from_slice(&(u32::try_from(i).unwrap() + 1).to_be_bytes());
            UserId::from_bytes(b)
        })
        .collect();
    let bad_entry = LocalBlindOutboxEntryV1 {
        entry_id: blind_outbox_invite_batch_entry_id(conv_domain, 0),
        parent_domain,
        target_domain: conv_domain,
        payload: LocalBlindOutboxPayloadV1::PrivateInvite {
            invite: Box::new(make_invite()),
            pending_recipients: oversized_recipients,
        },
        created_at_ms: 1000,
    };
    assert!(matches!(
        host.upsert_blind_outbox_entry(bad_entry, &mut entropy),
        Err(ProductError::InvalidInput)
    ));
    assert!(host.list_blind_outbox_entries().unwrap().is_empty());

    // Splitting 300 recipients into 2 bounded batches commits cleanly and tracks sticky custody.
    let recipients_300: Vec<UserId> = (0..300_u32)
        .map(|i| {
            let mut b = [0_u8; 32];
            b[..4].copy_from_slice(&(i + 1).to_be_bytes());
            UserId::from_bytes(b)
        })
        .collect();
    let batch0_id = blind_outbox_invite_batch_entry_id(conv_domain, 0);
    let batch1_id = blind_outbox_invite_batch_entry_id(conv_domain, 1);
    host.upsert_blind_outbox_entry(
        LocalBlindOutboxEntryV1 {
            entry_id: batch0_id.clone(),
            parent_domain,
            target_domain: conv_domain,
            payload: LocalBlindOutboxPayloadV1::PrivateInvite {
                invite: Box::new(make_invite()),
                pending_recipients: recipients_300[..MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS].to_vec(),
            },
            created_at_ms: 1000,
        },
        &mut entropy,
    )
    .unwrap();
    host.upsert_blind_outbox_entry(
        LocalBlindOutboxEntryV1 {
            entry_id: batch1_id.clone(),
            parent_domain,
            target_domain: conv_domain,
            payload: LocalBlindOutboxPayloadV1::PrivateInvite {
                invite: Box::new(make_invite()),
                pending_recipients: recipients_300[MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS..].to_vec(),
            },
            created_at_ms: 1000,
        },
        &mut entropy,
    )
    .unwrap();
    assert_eq!(host.list_blind_outbox_entries().unwrap().len(), 2);
    assert_eq!(
        host.blind_invite_delivery_status(conv_domain).unwrap(),
        Some(LocalInviteDeliveryStateV1::Pending)
    );

    // Batch 0 completes via CustodianStored while Batch 1 is still Pending.
    let batch0_custody: Vec<UserId> = recipients_300[..MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS].to_vec();
    let batch1_direct: Vec<UserId> = recipients_300[MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS..].to_vec();
    host.complete_blind_outbox_invite_batch(
        &batch0_id,
        conv_domain,
        None,
        LocalInviteDeliveryStateV1::CustodianStored,
        &[],
        &batch0_custody,
        &mut entropy,
    )
    .unwrap();
    assert_eq!(
        host.blind_invite_delivery_status(conv_domain).unwrap(),
        Some(LocalInviteDeliveryStateV1::Pending)
    );

    // Batch 1 completes via Delivered -> overall status MUST stay CustodianStored (sticky!)
    // and custody_only_users MUST still retain Batch 0 recipients.
    host.complete_blind_outbox_invite_batch(
        &batch1_id,
        conv_domain,
        None,
        LocalInviteDeliveryStateV1::Delivered,
        &batch1_direct,
        &[],
        &mut entropy,
    )
    .unwrap();
    assert!(!host.has_pending_blind_invite(conv_domain).unwrap());
    let (status, custody_only) = host.blind_invite_delivery_details(conv_domain).unwrap();
    assert_eq!(status, Some(LocalInviteDeliveryStateV1::CustodianStored));
    assert_eq!(custody_only.len(), MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS);
    assert!(custody_only.contains(&recipients_300[0]));
    assert!(!custody_only.contains(&recipients_300[MAX_LOCAL_BLIND_OUTBOX_RECIPIENTS]));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn waiting_seal_allows_unrotated_bootstrap_phase_but_blocks_post_rotation_downgrade() {
    use protocol_types::conversation::ConversationKind;
    use replica_kernel::ControlStatus;

    let (mut alice, _, _, _) = new_in_memory_host(83);
    let mut alice_entropy = CounterEntropy::new(8300);
    let (mut bob, _, _, _) = new_in_memory_host(84);
    let mut bob_entropy = CounterEntropy::new(8400);
    let alice_subject = alice.status().subject.unwrap();
    let bob_user = bob.status().subject.unwrap().user;

    let space = SpaceId::from_bytes([0x83; 32]);
    let parent_domain = space.default_domain();
    alice
        .create_domain(op(1), parent_domain, PROFILE, &mut alice_entropy)
        .unwrap();

    let bob_genesis = match bob
        .host()
        .session()
        .unwrap()
        .local_control_evidence(replica_kernel::ControlEvidenceKey::User(
            bob_user,
            bob.host()
                .session()
                .unwrap()
                .kernel()
                .unwrap()
                .identity(bob_user)
                .unwrap()
                .current_control()
                .unwrap(),
        ))
        .unwrap()
        .unwrap()
    {
        ControlEvidence::UserGenesis(genesis) => genesis,
        other => panic!("unexpected evidence: {other:?}"),
    };
    alice
        .host_mut()
        .session_mut()
        .unwrap()
        .apply_control(
            ControlTransition::InitializeUser {
                genesis: bob_genesis,
                expected_user: bob_user,
                expected_profile: IDENTITY_PROFILE,
            },
            &mut alice_entropy,
        )
        .unwrap();
    alice.reauthenticate_caller().unwrap();
    // Helper: observe domain controls on receiver in order, optionally leaving the final
    // WaitingSeal control unfinished so we can test WaitingSeal behavior directly.
    let observe_domain_controls = |sender: &Host<_, _>,
                                   receiver: &mut Host<_, _>,
                                   domain: AccessDomainId,
                                   leave_last_unsealed: bool,
                                   entropy: &mut CounterEntropy| {
        let s_session = sender.host().session().unwrap();
        let s_kernel = s_session.kernel().unwrap();
        let s_caller = sender.caller().unwrap();
        let head = s_kernel
            .authority(domain)
            .unwrap()
            .current_control()
            .unwrap();
        let evidence = s_session
            .local_control_evidence_closure([replica_kernel::ControlEvidenceKey::Domain(
                domain, head,
            )])
            .unwrap()
            .unwrap();
        let last_ctrl_idx = evidence
            .iter()
            .rposition(|e| matches!(e, ControlEvidence::DomainControl(_)))
            .unwrap();
        for (idx, item) in evidence.into_iter().enumerate() {
            match item {
                ControlEvidence::UserGenesis(genesis) => {
                    let r_session = receiver.host_mut().session_mut().unwrap();
                    if r_session.kernel().unwrap().identity(genesis.user).is_err() {
                        let expected_user = genesis.user;
                        r_session
                            .apply_control(
                                ControlTransition::InitializeUser {
                                    genesis,
                                    expected_user,
                                    expected_profile: IDENTITY_PROFILE,
                                },
                                entropy,
                            )
                            .unwrap();
                    }
                }
                ControlEvidence::DomainGenesis(genesis) => {
                    let r_session = receiver.host_mut().session_mut().unwrap();
                    if r_session
                        .kernel()
                        .unwrap()
                        .authority(genesis.domain)
                        .is_err()
                    {
                        r_session
                            .apply_control(ControlTransition::CreateDomain(genesis), entropy)
                            .unwrap();
                    }
                }
                ControlEvidence::DomainControl(record) => {
                    let id = protocol_types::DomainControlId::from_object_id(record.object_id());
                    let r_session = receiver.host_mut().session_mut().unwrap();
                    if r_session
                        .local_control_evidence(replica_kernel::ControlEvidenceKey::Domain(
                            domain, id,
                        ))
                        .unwrap()
                        .is_none()
                    {
                        r_session
                            .apply_control(ControlTransition::ObserveDomain(record), entropy)
                            .unwrap();
                        receiver.reauthenticate_caller().unwrap();
                        let _ = receiver.with_session_and_objects(|session, _, caller| {
                            Ok(session.reconcile_domain_materials(caller, domain, entropy)?)
                        });
                    }
                    let should_finish = !leave_last_unsealed || idx < last_ctrl_idx;
                    let r_session = receiver.host_mut().session_mut().unwrap();
                    if should_finish
                        && r_session
                            .kernel()
                            .unwrap()
                            .authority(domain)
                            .unwrap()
                            .status()
                            == ControlStatus::WaitingSeal
                    {
                        let seal_idx = s_session
                            .local_history_seal_index(domain, id)
                            .unwrap()
                            .unwrap();
                        for (&resource, fact_ids) in seal_idx.claims() {
                            let facts = s_kernel
                                .read_disclosable_resource_facts(
                                    s_caller,
                                    ResourceRef { domain, resource },
                                    id,
                                    head,
                                    fact_ids,
                                )
                                .unwrap();
                            let mut pending_facts = facts;
                            while !pending_facts.is_empty() {
                                let before = pending_facts.len();
                                let mut next = Vec::new();
                                for fact in pending_facts {
                                    if r_session.retain_history_candidate(&fact, entropy).is_err() {
                                        next.push(fact);
                                    }
                                }
                                assert!(
                                    next.len() < before,
                                    "unable to make progress retaining seal facts"
                                );
                                pending_facts = next;
                            }
                        }
                        r_session
                            .finish_domain(domain, id, &seal_idx, entropy)
                            .unwrap();
                    }
                }
                ControlEvidence::UserControl(_)
                | ControlEvidence::UserRecovery(_)
                | ControlEvidence::DomainRecovery(_) => {}
            }
        }
        receiver.reauthenticate_caller().unwrap();
        if !leave_last_unsealed {
            let _ = receiver.with_session_and_objects(|session, _, caller| {
                Ok(session.reconcile_domain_materials(caller, domain, entropy)?)
            });
        }
    };

    alice
        .set_domain_member(
            op(2),
            parent_domain,
            PROFILE,
            bob_user,
            Some(Role::Editor),
            IntentNonce::from_bytes([0x21; 32]),
            IntentNonce::from_bytes([0x22; 32]),
            &mut alice_entropy,
        )
        .unwrap();
    observe_domain_controls(&alice, &mut bob, parent_domain, false, &mut bob_entropy);

    let conv_domain = AccessDomainId::from_bytes([0x85; 32]);
    let (link, invite_payload) = alice
        .create_private_conversation_payload(
            op(3),
            space,
            ConversationKind::Dm,
            None,
            vec![bob_user],
            conv_domain,
            ResourceId::from_bytes([0x86; 32]),
            ResourceId::from_bytes([0x87; 32]),
            ResourceId::from_bytes([0x88; 32]),
            PROFILE,
            Vec::new(),
            1000,
            &mut alice_entropy,
        )
        .unwrap();
    let initial_epoch = link.bootstrap_key_epoch;
    assert!(initial_epoch >= 1);

    bob.accept_verified_conversation_invite(alice_subject, invite_payload, 1000, &mut bob_entropy)
        .unwrap();

    // Case 1: Bob observes unrotated initial conv_domain in WaitingSeal (qualified_phase == initial_epoch)
    // -> must resolve to bootstrap_bucket_key rather than failing dead on current_phase() == Err(WaitingSeal).
    observe_domain_controls(&alice, &mut bob, conv_domain, true, &mut bob_entropy);
    let (status_1, qphase_1) = bob
        .with_session_and_objects(|session, _, _| {
            let auth = session.kernel()?.authority(conv_domain)?;
            Ok((auth.status(), auth.qualified_phase()?))
        })
        .unwrap();
    assert_eq!(status_1, ControlStatus::WaitingSeal);
    assert_eq!(qphase_1, initial_epoch);
    let (got_parent, got_key, got_epoch) =
        bob.current_conversation_bucket_key(conv_domain).unwrap();
    assert_eq!(got_parent, parent_domain);
    assert_eq!(got_key, link.bootstrap_bucket_key);
    assert_eq!(got_epoch, initial_epoch);

    // Finish initial controls on Bob, then Alice rotates conv_domain to a newer phase.
    observe_domain_controls(&alice, &mut bob, conv_domain, false, &mut bob_entropy);
    alice
        .set_domain_member(
            op(4),
            conv_domain,
            PROFILE,
            bob_user,
            Some(Role::Viewer),
            IntentNonce::from_bytes([0x32; 32]),
            IntentNonce::from_bytes([0x33; 32]),
            &mut alice_entropy,
        )
        .unwrap();
    let (_, _, epoch_after_rot) = alice.current_conversation_bucket_key(conv_domain).unwrap();
    assert!(epoch_after_rot > initial_epoch);

    // Case 2: Bob observes rotated conv_domain in WaitingSeal (qualified_phase > initial_epoch)
    // -> MUST fail closed with WaitingSeal and NEVER downgrade to bootstrap_bucket_key!
    observe_domain_controls(&alice, &mut bob, conv_domain, true, &mut bob_entropy);
    let (status_2, qphase_2) = bob
        .with_session_and_objects(|session, _, _| {
            let auth = session.kernel()?.authority(conv_domain)?;
            Ok((auth.status(), auth.qualified_phase()?))
        })
        .unwrap();
    assert_eq!(status_2, ControlStatus::WaitingSeal);
    assert!(qphase_2 > initial_epoch);
    let res = bob.current_conversation_bucket_key(conv_domain);
    assert!(
        matches!(res, Err(ProductError::Rule(RuleError::WaitingSeal))),
        "post-rotation WaitingSeal must fail closed without downgrading to bootstrap key, got {res:?}"
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[test]
fn private_conversation_invariants_immutable_link_and_reconcile_interrupted_rekey() {
    use protocol_types::control::ControlScope;
    use protocol_types::conversation::{ConversationInvitePayloadV1, ConversationKind};
    use replica_kernel::authority::{DomainChange, DomainProposal};
    use replica_kernel::{Request, SignedRequest};

    let (mut alice, _, _, _) = new_in_memory_host(91);
    let mut alice_entropy = CounterEntropy::new(9100);
    let (mut bob, _, _, _) = new_in_memory_host(92);
    let mut bob_entropy = CounterEntropy::new(9200);
    let (mut charlie, _, _, _) = new_in_memory_host(93);
    let mut charlie_entropy = CounterEntropy::new(9300);

    let alice_subject = alice.status().subject.unwrap();
    let bob_subject = bob.status().subject.unwrap();
    let bob_user = bob_subject.user;
    let charlie_user = charlie.status().subject.unwrap().user;

    let space = SpaceId::from_bytes([0x91; 32]);
    let parent_domain = space.default_domain();
    alice
        .create_domain(op(1), parent_domain, PROFILE, &mut alice_entropy)
        .unwrap();

    // Register Bob & Charlie user geneses on Alice and add both to parent_domain.
    for (peer_host, peer_user) in [(&bob, bob_user), (&charlie, charlie_user)] {
        let genesis = match peer_host
            .host()
            .session()
            .unwrap()
            .local_control_evidence(replica_kernel::ControlEvidenceKey::User(
                peer_user,
                peer_host
                    .host()
                    .session()
                    .unwrap()
                    .kernel()
                    .unwrap()
                    .identity(peer_user)
                    .unwrap()
                    .current_control()
                    .unwrap(),
            ))
            .unwrap()
            .unwrap()
        {
            ControlEvidence::UserGenesis(g) => g,
            other => panic!("unexpected evidence: {other:?}"),
        };
        alice
            .host_mut()
            .session_mut()
            .unwrap()
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis,
                    expected_user: peer_user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut alice_entropy,
            )
            .unwrap();
        alice.reauthenticate_caller().unwrap();
    }
    alice
        .set_domain_member(
            op(2),
            parent_domain,
            PROFILE,
            bob_user,
            Some(Role::Editor),
            IntentNonce::from_bytes([0x21; 32]),
            IntentNonce::from_bytes([0x22; 32]),
            &mut alice_entropy,
        )
        .unwrap();
    alice
        .set_domain_member(
            op(3),
            parent_domain,
            PROFILE,
            charlie_user,
            Some(Role::Editor),
            IntentNonce::from_bytes([0x23; 32]),
            IntentNonce::from_bytes([0x24; 32]),
            &mut alice_entropy,
        )
        .unwrap();

    // Sync parent_domain controls onto Bob.
    let sync_domain = |sender: &Host<_, _>,
                       receiver: &mut Host<_, _>,
                       domain: AccessDomainId,
                       entropy: &mut CounterEntropy| {
        let s_session = sender.host().session().unwrap();
        let s_kernel = s_session.kernel().unwrap();
        let s_caller = sender.caller().unwrap();
        let head = s_kernel
            .authority(domain)
            .unwrap()
            .current_control()
            .unwrap();
        let evidence = s_session
            .local_control_evidence_closure([replica_kernel::ControlEvidenceKey::Domain(
                domain, head,
            )])
            .unwrap()
            .unwrap();
        for item in evidence {
            match item {
                ControlEvidence::UserGenesis(genesis) => {
                    let r_session = receiver.host_mut().session_mut().unwrap();
                    if r_session.kernel().unwrap().identity(genesis.user).is_err() {
                        let expected_user = genesis.user;
                        r_session
                            .apply_control(
                                ControlTransition::InitializeUser {
                                    genesis,
                                    expected_user,
                                    expected_profile: IDENTITY_PROFILE,
                                },
                                entropy,
                            )
                            .unwrap();
                    }
                }
                ControlEvidence::DomainGenesis(genesis) => {
                    let r_session = receiver.host_mut().session_mut().unwrap();
                    if r_session
                        .kernel()
                        .unwrap()
                        .authority(genesis.domain)
                        .is_err()
                    {
                        r_session
                            .apply_control(ControlTransition::CreateDomain(genesis), entropy)
                            .unwrap();
                    }
                }
                ControlEvidence::DomainControl(record) => {
                    let id = protocol_types::DomainControlId::from_object_id(record.object_id());
                    let r_session = receiver.host_mut().session_mut().unwrap();
                    if r_session
                        .local_control_evidence(replica_kernel::ControlEvidenceKey::Domain(
                            domain, id,
                        ))
                        .unwrap()
                        .is_none()
                    {
                        r_session
                            .apply_control(ControlTransition::ObserveDomain(record), entropy)
                            .unwrap();
                        receiver.reauthenticate_caller().unwrap();
                        let _ = receiver.with_session_and_objects(|session, _, caller| {
                            Ok(session.reconcile_domain_materials(caller, domain, entropy)?)
                        });
                    }
                    let r_session = receiver.host_mut().session_mut().unwrap();
                    if r_session
                        .kernel()
                        .unwrap()
                        .authority(domain)
                        .unwrap()
                        .status()
                        == replica_kernel::ControlStatus::WaitingSeal
                    {
                        let seal_idx = s_session
                            .local_history_seal_index(domain, id)
                            .unwrap()
                            .unwrap();
                        for (&resource, fact_ids) in seal_idx.claims() {
                            let facts = s_kernel
                                .read_disclosable_resource_facts(
                                    s_caller,
                                    ResourceRef { domain, resource },
                                    id,
                                    head,
                                    fact_ids,
                                )
                                .unwrap();
                            let mut pending_facts = facts;
                            while !pending_facts.is_empty() {
                                let before = pending_facts.len();
                                let mut next = Vec::new();
                                for fact in pending_facts {
                                    if r_session.retain_history_candidate(&fact, entropy).is_err() {
                                        next.push(fact);
                                    }
                                }
                                assert!(
                                    next.len() < before,
                                    "unable to make progress retaining seal facts"
                                );
                                pending_facts = next;
                            }
                        }
                        r_session
                            .finish_domain(domain, id, &seal_idx, entropy)
                            .unwrap();
                    }
                }
                ControlEvidence::UserControl(_)
                | ControlEvidence::UserRecovery(_)
                | ControlEvidence::DomainRecovery(_) => {}
            }
        }
        receiver.reauthenticate_caller().unwrap();
        let _ = receiver.with_session_and_objects(|session, _, caller| {
            Ok(session.reconcile_domain_materials(caller, domain, entropy)?)
        });
    };

    sync_domain(&alice, &mut bob, parent_domain, &mut bob_entropy);
    sync_domain(&alice, &mut charlie, parent_domain, &mut charlie_entropy);

    // 1. Alice creates a 3-person PrivateGroup (Alice, Bob, Charlie).
    let conv_domain = AccessDomainId::from_bytes([0x95; 32]);
    let (link, invite_payload) = alice
        .create_private_conversation_payload(
            op(4),
            space,
            ConversationKind::PrivateGroup,
            Some("Core".to_owned()),
            vec![bob_user, charlie_user],
            conv_domain,
            ResourceId::from_bytes([0x96; 32]),
            ResourceId::from_bytes([0x97; 32]),
            ResourceId::from_bytes([0x98; 32]),
            PROFILE,
            Vec::new(),
            1000,
            &mut alice_entropy,
        )
        .unwrap();

    // R2 (F3): Before Bob syncs `conv_domain` authority, `conversation_membership_complete` is FALSE.
    bob.accept_verified_conversation_invite(
        alice_subject,
        invite_payload.clone(),
        1000,
        &mut bob_entropy,
    )
    .unwrap();
    assert!(!bob.conversation_membership_complete(conv_domain).unwrap());

    // R7 (F9): Subsequent invite attempting to overwrite bootstrap_bucket_key / epoch / inviter MUST conflict!
    let mut tampered_key_invite = invite_payload.clone();
    tampered_key_invite.bootstrap_bucket_key = [0xee; 32];
    assert!(
        bob.accept_verified_conversation_invite(
            alice_subject,
            tampered_key_invite,
            1001,
            &mut bob_entropy,
        )
        .is_err(),
        "subsequent invite must never overwrite bootstrap_bucket_key"
    );
    let mut tampered_epoch_invite = invite_payload.clone();
    tampered_epoch_invite.bootstrap_key_epoch = link.bootstrap_key_epoch + 1;
    assert!(
        bob.accept_verified_conversation_invite(
            alice_subject,
            tampered_epoch_invite,
            1002,
            &mut bob_entropy,
        )
        .is_err(),
        "subsequent invite must never overwrite bootstrap_key_epoch"
    );
    assert!(
        bob.accept_verified_conversation_invite(
            bob_subject,
            invite_payload.clone(),
            1003,
            &mut bob_entropy,
        )
        .is_err(),
        "subsequent invite from different inviter must never overwrite existing link"
    );
    let stored_bob_link = bob.conversation_link(conv_domain).unwrap().unwrap();
    assert_eq!(
        stored_bob_link.bootstrap_bucket_key,
        link.bootstrap_bucket_key
    );
    assert_eq!(
        stored_bob_link.bootstrap_key_epoch,
        link.bootstrap_key_epoch
    );
    assert_eq!(stored_bob_link.inviter, alice_subject);

    // R7 (Destructive Reconciliation):
    // a) Invite targeting `parent_domain` itself must be rejected.
    let mut self_parent_invite = invite_payload.clone();
    self_parent_invite.conversation_domain = parent_domain;
    assert!(
        alice
            .accept_verified_conversation_invite(
                bob_subject,
                self_parent_invite,
                1004,
                &mut alice_entropy,
            )
            .is_err(),
        "invite targeting parent_domain itself must be rejected"
    );
    // b) Invite from Bob naming an unrelated domain owned by Alice must be rejected on Alice!
    let unrelated_domain = AccessDomainId::from_bytes([0x99; 32]);
    alice
        .create_domain(op(5), unrelated_domain, PROFILE, &mut alice_entropy)
        .unwrap();
    let unrelated_genesis = alice
        .host()
        .session()
        .unwrap()
        .kernel()
        .unwrap()
        .authority(unrelated_domain)
        .unwrap()
        .domain_index_binding()
        .genesis;
    let crafted_unrelated = ConversationInvitePayloadV1 {
        parent_space: space,
        parent_domain,
        conversation_domain: unrelated_domain,
        conversation_genesis: unrelated_genesis,
        kind: ConversationKind::PrivateGroup,
        title: Some("Spoof".to_owned()),
        dm_peer: None,
        root_directory: ResourceId::from_bytes([0xa1; 32]),
        messages_log: ResourceId::from_bytes([0xa2; 32]),
        attachments_directory: ResourceId::from_bytes([0xa3; 32]),
        bootstrap_bucket_key: [0xaa; 32],
        bootstrap_key_epoch: 1,
        entrypoints: Vec::new(),
        inviter: bob_subject,
    };
    assert!(
        alice
            .accept_verified_conversation_invite(
                bob_subject,
                crafted_unrelated,
                1005,
                &mut alice_entropy,
            )
            .is_err(),
        "invite from non-owner naming an existing locally owned domain must be rejected"
    );

    // Sync `conv_domain` onto Bob -> now `conversation_membership_complete` is TRUE!
    sync_domain(&alice, &mut bob, conv_domain, &mut bob_entropy);
    assert!(bob.conversation_membership_complete(conv_domain).unwrap());

    // R8 (F10): Simulate interrupted post-removal rekey on Alice: commit `SetMember { charlie, None }`
    // on `conv_domain` WITHOUT running `prepare_domain_rotation_with_stored_key` + `advance_domain_rotation`,
    // leaving `to_remove.is_empty()` while `key_phase < current_phase`!
    let phase_before = alice
        .host()
        .session()
        .unwrap()
        .kernel()
        .unwrap()
        .authority(conv_domain)
        .unwrap()
        .current_phase()
        .unwrap();
    let (removal_request, removal_seal) = alice
        .with_local_device_ref(|session, caller, signer| {
            let kernel = session.kernel()?;
            let authority = kernel.authority(conv_domain)?;
            let predecessor = authority.current_control()?;
            let term = authority.manager()?.term;
            let requester = kernel
                .identity(alice_subject.user)?
                .current_device(alice_subject.device)?
                .reference();
            let seal = kernel.current_seal_index(caller, conv_domain)?;
            let request = SignedRequest::sign(
                Request {
                    scope: ControlScope::Domain(conv_domain),
                    predecessor,
                    term,
                    requester,
                    nonce: IntentNonce::from_bytes([0x77; 32]),
                    action: DomainProposal {
                        change: DomainChange::SetMember {
                            user: charlie_user,
                            role: None,
                        },
                        seal: seal.commitment(),
                    },
                },
                signer,
            )?;
            Ok((request, seal))
        })
        .unwrap();
    alice
        .with_session_and_objects(|session, _, caller| {
            let record = session.issue_domain_control_with_stored_key(
                caller,
                removal_request,
                &mut alice_entropy,
            )?;
            let ctrl_id = protocol_types::DomainControlId::from_object_id(record.object_id());
            session.finish_domain(conv_domain, ctrl_id, &removal_seal, &mut alice_entropy)?;
            Ok(())
        })
        .unwrap();
    let (phase_after_removal, key_phase_before_repair) = alice
        .with_session_and_objects(|session, _, caller| {
            let kernel = session.kernel()?;
            let cp = kernel.authority(conv_domain)?.current_phase()?;
            let kp = match kernel.open_phase_secret_handle(caller, conv_domain) {
                Ok(h) => kernel.phase_secret_binding(&h)?.context.phase,
                Err(_) => 0,
            };
            Ok((cp, kp))
        })
        .unwrap();
    assert!(phase_after_removal > phase_before);
    assert!(
        key_phase_before_repair < phase_after_removal,
        "interrupted post-removal state must have key_phase < current_phase"
    );

    // Calling `revoke_removed_parent_members` on Alice MUST detect the incomplete rekey
    // even though `to_remove` is empty (Charlie is already absent from conv_domain), and
    // finish rotating keys so `key_phase == current_phase`!
    let removed = alice
        .revoke_removed_parent_members(conv_domain, PROFILE, &mut alice_entropy)
        .unwrap();
    assert!(removed.is_empty());
    let (phase_after_repair, key_phase_after_repair) = alice
        .with_session_and_objects(|session, _, caller| {
            let kernel = session.kernel()?;
            let cp = kernel.authority(conv_domain)?.current_phase()?;
            let h = kernel.open_phase_secret_handle(caller, conv_domain)?;
            let kp = kernel.phase_secret_binding(&h)?.context.phase;
            Ok((cp, kp))
        })
        .unwrap();
    assert_eq!(key_phase_after_repair, phase_after_repair);
}

fn incompressible_bytes(len: usize, mut seed: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let take = (len - out.len()).min(8);
        out.extend_from_slice(&z.to_le_bytes()[..take]);
    }
    out
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn append_log_lifecycle_inline_external_and_reopen_with_conversation_message_log() {
    use protocol_types::conversation::ConversationKind;
    use protocol_types::{
        LogEventRoot, MAX_INLINE_LOG_SEGMENT_BYTES, ResourceKind, ResourceWritePolicy, StorageEpoch,
    };

    let (mut host, model, mut keys, _) = new_in_memory_host(101);
    let mut entropy = CounterEntropy::new(10_100);
    let subject = host.status().subject.unwrap();
    let (bob_host, _, _, _) = new_in_memory_host(100);
    let bob_user = bob_host.status().subject.unwrap().user;
    let bob_genesis = match bob_host
        .host()
        .session()
        .unwrap()
        .local_control_evidence(replica_kernel::ControlEvidenceKey::User(
            bob_user,
            bob_host
                .host()
                .session()
                .unwrap()
                .kernel()
                .unwrap()
                .identity(bob_user)
                .unwrap()
                .current_control()
                .unwrap(),
        ))
        .unwrap()
        .unwrap()
    {
        ControlEvidence::UserGenesis(g) => g,
        other => panic!("unexpected evidence: {other:?}"),
    };
    host.host_mut()
        .session_mut()
        .unwrap()
        .apply_control(
            ControlTransition::InitializeUser {
                genesis: bob_genesis,
                expected_user: bob_user,
                expected_profile: IDENTITY_PROFILE,
            },
            &mut entropy,
        )
        .unwrap();
    host.reauthenticate_caller().unwrap();

    let space = SpaceId::from_bytes([0xb1; 32]);
    let summary = host
        .create_space(
            op(1),
            space,
            PROFILE,
            EntryName::new("LogSpace").unwrap(),
            &mut entropy,
        )
        .unwrap();
    let domain = summary.default_domain;
    host.set_domain_member(
        op(10),
        domain,
        PROFILE,
        bob_user,
        Some(Role::Editor),
        IntentNonce::from_bytes([0xa1; 32]),
        IntentNonce::from_bytes([0xa2; 32]),
        &mut entropy,
    )
    .unwrap();
    let root_ref = ResourceRef {
        domain,
        resource: summary.root_directory,
    };

    let mounted_log_id = ResourceId::from_bytes([0xb2; 32]);
    let mounted_log_ref = ResourceRef {
        domain,
        resource: mounted_log_id,
    };
    let genesis = host
        .create_mounted_append_log(
            op(2),
            root_ref,
            EntryName::new("events").unwrap(),
            mounted_log_id,
            PROFILE,
            ResourceWritePolicy::DomainEditors,
            &mut entropy,
        )
        .unwrap();

    let listing = host.list_directory(root_ref).unwrap();
    assert!(
        listing
            .entries
            .iter()
            .any(|e| e.target == mounted_log_ref && e.kind == Some(ResourceKind::AppendLog))
    );

    let inline_payload = b"first-inline-log-segment".to_vec();
    let seg1 = host
        .append_log_segment(
            mounted_log_ref,
            PROFILE,
            StorageEpoch::new(1),
            3,
            LogEventRoot::from_bytes([0x01; 32]),
            &inline_payload,
            &[],
            &mut entropy,
        )
        .unwrap();

    let external_payload =
        incompressible_bytes(MAX_INLINE_LOG_SEGMENT_BYTES + 4096, 0x6c6f_675f_6578_7431);
    let seg2 = host
        .append_log_segment(
            mounted_log_ref,
            PROFILE,
            StorageEpoch::new(2),
            9,
            LogEventRoot::from_bytes([0x02; 32]),
            &external_payload,
            &[],
            &mut entropy,
        )
        .unwrap();

    let segments = host.list_log_segments(mounted_log_ref).unwrap();
    assert_eq!(segments.len(), 2);
    assert_eq!(segments[0].fact_id, seg1);
    assert_eq!(segments[0].parents.as_slice(), &[genesis]);
    assert!(segments[0].is_inline);
    assert_eq!(segments[0].byte_len, inline_payload.len() as u64);
    assert!(segments[0].body_available);
    assert_eq!(segments[1].fact_id, seg2);
    assert_eq!(segments[1].parents.as_slice(), &[seg1]);
    assert!(!segments[1].is_inline);
    assert_eq!(segments[1].byte_len, external_payload.len() as u64);
    assert!(segments[1].body_available);
    assert_eq!(
        host.read_log_segment_bytes(mounted_log_ref, seg1).unwrap(),
        inline_payload
    );
    assert_eq!(
        host.read_log_segment_bytes(mounted_log_ref, seg2).unwrap(),
        external_payload
    );

    // Private conversations initialize `messages_log` as `ResourceKind::AppendLog`.
    let conv_domain = AccessDomainId::from_bytes([0xb3; 32]);
    let (link, _) = host
        .create_private_conversation_payload(
            op(3),
            space,
            ConversationKind::PrivateGroup,
            Some("LogChat".to_owned()),
            vec![bob_user],
            conv_domain,
            ResourceId::from_bytes([0xb4; 32]),
            ResourceId::from_bytes([0xb5; 32]),
            ResourceId::from_bytes([0xb6; 32]),
            PROFILE,
            Vec::new(),
            1_000,
            &mut entropy,
        )
        .unwrap();
    let msg_log_ref = ResourceRef {
        domain: conv_domain,
        resource: link.messages_log,
    };
    let conv_root_listing = host
        .list_directory(ResourceRef {
            domain: conv_domain,
            resource: link.root_directory,
        })
        .unwrap();
    assert!(
        conv_root_listing
            .entries
            .iter()
            .any(|e| e.target == msg_log_ref && e.kind == Some(ResourceKind::AppendLog))
    );
    let chat_seg = host
        .append_log_segment(
            msg_log_ref,
            PROFILE,
            StorageEpoch::new(1),
            1,
            LogEventRoot::from_bytes([0x03; 32]),
            b"hello-append-log",
            &[],
            &mut entropy,
        )
        .unwrap();

    // Lock, reopen from repository + object store, and confirm persistence of segments.
    host.lock().unwrap();
    host.finish_lock(&mut entropy).unwrap();
    let (_, objects, _) = host.into_parts();
    let mut reopened = Host::open_existing(
        model.repository(),
        |_| Ok(objects),
        &mut keys,
        USER,
        &mut entropy,
    )
    .unwrap();
    reopened
        .unlock(subject, &mut keys, USER, &mut entropy)
        .unwrap();

    let persisted = reopened.list_log_segments(mounted_log_ref).unwrap();
    assert_eq!(persisted, segments);
    assert_eq!(
        reopened
            .read_log_segment_bytes(mounted_log_ref, seg1)
            .unwrap(),
        inline_payload
    );
    assert_eq!(
        reopened
            .read_log_segment_bytes(mounted_log_ref, seg2)
            .unwrap(),
        external_payload
    );
    assert_eq!(
        reopened
            .read_log_segment_bytes(msg_log_ref, chat_seg)
            .unwrap(),
        b"hello-append-log"
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn domain_delta_capsule_syncs_out_of_order_is_idempotent_and_respects_wire_budget() {
    use protocol_types::blind_mailbox::MAX_BLIND_ENVELOPE_PAYLOAD_BYTES;
    use protocol_types::conversation::ConversationKind;
    use protocol_types::{
        FactId, LogEventRoot, MAX_INLINE_LOG_SEGMENT_BYTES, ResourceKind, StorageEpoch,
    };

    let (mut alice, _, _, _) = new_in_memory_host(102);
    let mut alice_entropy = CounterEntropy::new(10_200);
    let (mut bob, _, _, _) = new_in_memory_host(103);
    let mut bob_entropy = CounterEntropy::new(10_300);
    let (mut carol, _, _, _) = new_in_memory_host(104);
    let mut carol_entropy = CounterEntropy::new(10_400);

    let bob_user = bob.status().subject.unwrap().user;
    let carol_user = carol.status().subject.unwrap().user;

    let space = SpaceId::from_bytes([0xc1; 32]);
    let parent_domain = space.default_domain();
    alice
        .create_domain(op(1), parent_domain, PROFILE, &mut alice_entropy)
        .unwrap();

    for (idx, (peer_host, peer_user)) in [(&bob, bob_user), (&carol, carol_user)]
        .into_iter()
        .enumerate()
    {
        let genesis = match peer_host
            .host()
            .session()
            .unwrap()
            .local_control_evidence(replica_kernel::ControlEvidenceKey::User(
                peer_user,
                peer_host
                    .host()
                    .session()
                    .unwrap()
                    .kernel()
                    .unwrap()
                    .identity(peer_user)
                    .unwrap()
                    .current_control()
                    .unwrap(),
            ))
            .unwrap()
            .unwrap()
        {
            ControlEvidence::UserGenesis(g) => g,
            other => panic!("unexpected evidence: {other:?}"),
        };
        alice
            .host_mut()
            .session_mut()
            .unwrap()
            .apply_control(
                ControlTransition::InitializeUser {
                    genesis,
                    expected_user: peer_user,
                    expected_profile: IDENTITY_PROFILE,
                },
                &mut alice_entropy,
            )
            .unwrap();
        alice.reauthenticate_caller().unwrap();
        let tag = u8::try_from(idx + 1).unwrap();
        alice
            .set_domain_member(
                op(10 + tag),
                parent_domain,
                PROFILE,
                peer_user,
                Some(Role::Editor),
                IntentNonce::from_bytes([0x10 + tag; 32]),
                IntentNonce::from_bytes([0x20 + tag; 32]),
                &mut alice_entropy,
            )
            .unwrap();
    }

    sync_domain_controls_only(&alice, &mut bob, parent_domain, &mut bob_entropy);
    sync_domain_controls_only(&alice, &mut carol, parent_domain, &mut carol_entropy);

    let conv_domain = AccessDomainId::from_bytes([0xc2; 32]);
    let (link, _) = alice
        .create_private_conversation_payload(
            op(20),
            space,
            ConversationKind::PrivateGroup,
            Some("CapsuleGroup".to_owned()),
            vec![bob_user, carol_user],
            conv_domain,
            ResourceId::from_bytes([0xc3; 32]),
            ResourceId::from_bytes([0xc4; 32]),
            ResourceId::from_bytes([0xc5; 32]),
            PROFILE,
            Vec::new(),
            1_000,
            &mut alice_entropy,
        )
        .unwrap();
    let msg_ref = ResourceRef {
        domain: conv_domain,
        resource: link.messages_log,
    };
    let inline_bytes = b"capsule-inline-msg".to_vec();
    let seg_inline = alice
        .append_log_segment(
            msg_ref,
            PROFILE,
            StorageEpoch::new(1),
            1,
            LogEventRoot::from_bytes([0x11; 32]),
            &inline_bytes,
            &[],
            &mut alice_entropy,
        )
        .unwrap();
    let external_bytes =
        incompressible_bytes(MAX_INLINE_LOG_SEGMENT_BYTES + 8192, 0x6361_7073_756c_6531);
    let seg_external = alice
        .append_log_segment(
            msg_ref,
            PROFILE,
            StorageEpoch::new(2),
            4,
            LogEventRoot::from_bytes([0x22; 32]),
            &external_bytes,
            &[],
            &mut alice_entropy,
        )
        .unwrap();

    let all_conv_facts = alice
        .with_session_and_objects(|session, _, caller| {
            let kernel = session.kernel()?;
            let mut collected: Vec<FactId> = Vec::new();
            for resource in kernel.domain_resources(caller, conv_domain)? {
                let target = ResourceRef {
                    domain: conv_domain,
                    resource,
                };
                let proofs = session.cached_resource_seal_proofs(target)?;
                let read = kernel.open_read(caller, conv_domain, resource, &proofs)?;
                match kernel.resource_kind(&read)? {
                    Some(ResourceKind::File) => {
                        collected.extend_from_slice(kernel.file_history(&read)?.versions());
                    }
                    Some(ResourceKind::AppendLog) => {
                        collected.extend_from_slice(kernel.log_history(&read)?.facts());
                    }
                    Some(ResourceKind::Directory) => {
                        let tips = kernel.directory_tips(&read)?;
                        let mut stack: Vec<FactId> = tips.as_slice().to_vec();
                        let mut seen = BTreeSet::new();
                        while let Some(id) = stack.pop() {
                            if seen.insert(id) {
                                collected.push(id);
                                let opened = kernel.read_fact(&read, id)?;
                                stack.extend(opened.body().parents.as_slice().iter().copied());
                            }
                        }
                    }
                    None => {}
                }
            }
            Ok(collected)
        })
        .unwrap();
    let expected_fact_count = all_conv_facts.len();
    assert!(expected_fact_count >= 7);

    let full_capsule = alice
        .build_domain_delta_capsule(
            parent_domain,
            conv_domain,
            &all_conv_facts,
            MAX_BLIND_ENVELOPE_PAYLOAD_BYTES,
        )
        .unwrap();
    assert_eq!(full_capsule.facts.len(), expected_fact_count);
    assert!(!full_capsule.objects.is_empty());

    // Reverse both controls and facts to force dependency deferral + fixpoint resolution.
    let mut out_of_order = full_capsule.clone();
    out_of_order.domain_controls.reverse();
    out_of_order.facts.reverse();

    let bob_report = bob
        .accept_domain_delta_capsule(&out_of_order, &mut bob_entropy)
        .unwrap();
    assert!(bob_report.controls_applied > 0);
    assert_eq!(bob_report.facts_retained, expected_fact_count);
    assert!(bob_report.objects_cached > 0);
    assert_eq!(bob_report.deferred_controls, 0);
    assert_eq!(bob_report.deferred_facts, 0);
    assert!(bob_report.missing_objects.is_empty());
    assert_eq!(
        bob.read_log_segment_bytes(msg_ref, seg_inline).unwrap(),
        inline_bytes
    );
    assert_eq!(
        bob.read_log_segment_bytes(msg_ref, seg_external).unwrap(),
        external_bytes
    );

    // Idempotent replay applies/retains/caches nothing new.
    let replay_report = bob
        .accept_domain_delta_capsule(&full_capsule, &mut bob_entropy)
        .unwrap();
    assert_eq!(replay_report.controls_applied, 0);
    assert_eq!(replay_report.facts_retained, 0);
    assert_eq!(replay_report.objects_cached, 0);
    assert_eq!(replay_report.deferred_controls, 0);
    assert_eq!(replay_report.deferred_facts, 0);
    assert!(replay_report.missing_objects.is_empty());

    // Tight budget fits controls + metadata facts while omitting >24 KiB external body objects.
    let tight_capsule = alice
        .build_domain_delta_capsule(parent_domain, conv_domain, &all_conv_facts, 24 * 1024)
        .unwrap();
    assert_eq!(tight_capsule.facts.len(), expected_fact_count);
    assert!(tight_capsule.objects.is_empty());

    let carol_report = carol
        .accept_domain_delta_capsule(&tight_capsule, &mut carol_entropy)
        .unwrap();
    assert_eq!(carol_report.facts_retained, expected_fact_count);
    assert_eq!(carol_report.objects_cached, 0);
    assert_eq!(carol_report.deferred_controls, 0);
    assert_eq!(carol_report.deferred_facts, 0);
    assert!(!carol_report.missing_objects.is_empty());
    assert_eq!(
        carol.read_log_segment_bytes(msg_ref, seg_inline).unwrap(),
        inline_bytes
    );
    assert!(matches!(
        carol.read_log_segment_bytes(msg_ref, seg_external),
        Err(ProductError::Intent(IntentError::MissingFileObject(_)))
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn management_outbox_decision_enforces_host_authority_reject_terminal_and_resync() {
    use peer_workflows::{OutboxExecution, OutboxPhase};
    use protocol_types::blind_mailbox::{ManagementDecisionOutcomeV1, ManagementDecisionPayloadV1};

    let (mut alice, _, _, _) = new_in_memory_host(105);
    let mut alice_entropy = CounterEntropy::new(10_500);
    let (mut bob, bob_model, mut bob_keys, _) = new_in_memory_host(106);
    let mut bob_entropy = CounterEntropy::new(10_600);

    let alice_subject = alice.status().subject.unwrap();
    let bob_subject = bob.status().subject.unwrap();
    let bob_user = bob_subject.user;

    let space = SpaceId::from_bytes([0xd1; 32]);
    let parent_domain = space.default_domain();
    alice
        .create_domain(op(1), parent_domain, PROFILE, &mut alice_entropy)
        .unwrap();

    let bob_genesis = match bob
        .host()
        .session()
        .unwrap()
        .local_control_evidence(replica_kernel::ControlEvidenceKey::User(
            bob_user,
            bob.host()
                .session()
                .unwrap()
                .kernel()
                .unwrap()
                .identity(bob_user)
                .unwrap()
                .current_control()
                .unwrap(),
        ))
        .unwrap()
        .unwrap()
    {
        ControlEvidence::UserGenesis(g) => g,
        other => panic!("unexpected evidence: {other:?}"),
    };
    alice
        .host_mut()
        .session_mut()
        .unwrap()
        .apply_control(
            ControlTransition::InitializeUser {
                genesis: bob_genesis,
                expected_user: bob_user,
                expected_profile: IDENTITY_PROFILE,
            },
            &mut alice_entropy,
        )
        .unwrap();
    alice.reauthenticate_caller().unwrap();
    alice
        .set_domain_member(
            op(2),
            parent_domain,
            PROFILE,
            bob_user,
            Some(Role::Manager {
                editors: true,
                viewers: true,
            }),
            IntentNonce::from_bytes([0x31; 32]),
            IntentNonce::from_bytes([0x32; 32]),
            &mut alice_entropy,
        )
        .unwrap();

    sync_domain_controls_only(&alice, &mut bob, parent_domain, &mut bob_entropy);

    bob.create_append_log(
        ResourceRef {
            domain: parent_domain,
            resource: ResourceId::from_bytes([0xd2; 32]),
        },
        PROFILE,
        protocol_types::ResourceWritePolicy::DomainEditors,
        &mut bob_entropy,
    )
    .unwrap();

    let queued1 = bob
        .with_session_and_objects(|session, _, caller| {
            Ok(session.execute_or_enqueue_domain_seal(
                caller,
                op(10),
                parent_domain,
                IntentNonce::from_bytes([0x41; 32]),
                &mut bob_entropy,
            )?)
        })
        .unwrap();
    assert!(matches!(queued1, OutboxExecution::Queued(_)));

    let queued2 = bob
        .with_session_and_objects(|session, _, caller| {
            Ok(session.execute_or_enqueue_domain_seal(
                caller,
                op(11),
                parent_domain,
                IntentNonce::from_bytes([0x42; 32]),
                &mut bob_entropy,
            )?)
        })
        .unwrap();
    assert!(matches!(queued2, OutboxExecution::Queued(_)));

    let spoofed_decision = ManagementDecisionPayloadV1 {
        parent_space_domain: parent_domain,
        target_domain: parent_domain,
        operation_id: op(10),
        outcome: ManagementDecisionOutcomeV1::Rejected {
            reason: "spoofed".to_owned(),
        },
        head_hint: None,
    };
    assert!(matches!(
        bob.apply_management_decision(bob_subject, &spoofed_decision, &mut bob_entropy),
        Err(ProductError::Intent(IntentError::Rule(
            RuleError::NotAuthorized
        )))
    ));
    assert_eq!(
        bob.outbox_status(op(10)).unwrap().phase,
        OutboxPhase::Prepared
    );

    let stale_decision = ManagementDecisionPayloadV1 {
        parent_space_domain: parent_domain,
        target_domain: parent_domain,
        operation_id: op(10),
        outcome: ManagementDecisionOutcomeV1::StaleDomain,
        head_hint: None,
    };
    assert_eq!(
        bob.apply_management_decision(alice_subject, &stale_decision, &mut bob_entropy)
            .unwrap()
            .unwrap()
            .phase,
        OutboxPhase::NeedsResync
    );

    let not_host_decision = ManagementDecisionPayloadV1 {
        parent_space_domain: parent_domain,
        target_domain: parent_domain,
        operation_id: op(11),
        outcome: ManagementDecisionOutcomeV1::NotHost,
        head_hint: None,
    };
    assert_eq!(
        bob.apply_management_decision(alice_subject, &not_host_decision, &mut bob_entropy)
            .unwrap()
            .unwrap()
            .phase,
        OutboxPhase::NeedsResync
    );

    let reject_decision = ManagementDecisionPayloadV1 {
        parent_space_domain: parent_domain,
        target_domain: parent_domain,
        operation_id: op(10),
        outcome: ManagementDecisionOutcomeV1::Rejected {
            reason: "policy denied".to_owned(),
        },
        head_hint: None,
    };
    assert_eq!(
        bob.apply_management_decision(alice_subject, &reject_decision, &mut bob_entropy)
            .unwrap()
            .unwrap()
            .phase,
        OutboxPhase::Rejected("policy denied".to_owned())
    );

    // Reopen Bob and confirm terminal `Rejected` phase survives and blocks re-enqueue.
    bob.lock().unwrap();
    bob.finish_lock(&mut bob_entropy).unwrap();
    let (_, bob_objects, _) = bob.into_parts();
    let mut reopened = Host::open_existing(
        bob_model.repository(),
        |_| Ok(bob_objects),
        &mut bob_keys,
        USER,
        &mut bob_entropy,
    )
    .unwrap();
    reopened
        .unlock(bob_subject, &mut bob_keys, USER, &mut bob_entropy)
        .unwrap();
    assert_eq!(
        reopened.outbox_status(op(10)).unwrap().phase,
        OutboxPhase::Rejected("policy denied".to_owned())
    );
    assert!(matches!(
        reopened.with_session_and_objects(|session, _, caller| {
            Ok(session.execute_or_enqueue_domain_seal(
                caller,
                op(10),
                parent_domain,
                IntentNonce::from_bytes([0x41; 32]),
                &mut bob_entropy,
            )?)
        }),
        Err(ProductError::Intent(IntentError::OutboxRejected))
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn blind_depot_cursor_state_and_conversation_receipt_state_persist_across_reopen() {
    use peer_workflows::BlindDepotCursorStateV1;
    use protocol_types::blind_mailbox::BlindEnvelopeId;
    use protocol_types::conversation::ConversationReceiptKindV1;
    use protocol_types::{DeviceId, DomainControlId, UserId};

    let (mut host, model, mut keys, _) = new_in_memory_host(107);
    let mut entropy = CounterEntropy::new(10_700);
    let subject = host.status().subject.unwrap();
    let custodian = DeviceId::from_bytes([0xe1; 32]);
    let parent_domain = AccessDomainId::from_bytes([0xe2; 32]);
    let conv_domain = AccessDomainId::from_bytes([0xe3; 32]);
    let peer_user = UserId::from_bytes([0xe4; 32]);
    let env_expired = BlindEnvelopeId::from_bytes([0xe5; 32]);
    let env_live = BlindEnvelopeId::from_bytes([0xe6; 32]);
    let head_ctrl = DomainControlId::from_object_id(ObjectId::from_bytes([0xe7; 32]));

    let mut state = BlindDepotCursorStateV1::default();
    assert!(
        state
            .advance_cursor(custodian, parent_domain, 1, 5)
            .unwrap()
    );
    assert!(
        !state
            .advance_cursor(custodian, parent_domain, 1, 4)
            .unwrap()
    );
    assert!(
        state
            .advance_cursor(custodian, parent_domain, 2, 1)
            .unwrap()
    );
    assert!(state.mark_seen(env_expired, 100, 10));
    assert!(state.mark_seen(env_live, 500, 10));
    assert_eq!(state.prune_seen_envelopes(100), 1);
    state
        .record_blind_relayed_outbox(op(20), head_ctrl)
        .unwrap();
    host.save_blind_depot_cursor_state(&state, &mut entropy)
        .unwrap();

    assert!(
        host.record_conversation_receipt(
            conv_domain,
            peer_user,
            ConversationReceiptKindV1::Read,
            "seg-1",
            500,
            &mut entropy,
        )
        .unwrap()
    );

    host.lock().unwrap();
    host.finish_lock(&mut entropy).unwrap();
    let (_, objects, _) = host.into_parts();
    let mut reopened = Host::open_existing(
        model.repository(),
        |_| Ok(objects),
        &mut keys,
        USER,
        &mut entropy,
    )
    .unwrap();
    reopened
        .unlock(subject, &mut keys, USER, &mut entropy)
        .unwrap();

    let loaded_cursor = reopened.load_blind_depot_cursor_state().unwrap();
    assert_eq!(loaded_cursor, state);
    assert!(!loaded_cursor.is_seen(&env_expired, 150));
    assert!(loaded_cursor.is_seen(&env_live, 150));

    let loaded_rcpt = reopened.list_conversation_receipts(conv_domain).unwrap();
    let mark = loaded_rcpt.read.get(&peer_user).unwrap();
    assert_eq!(mark.up_to_message_id, "seg-1");
    assert_eq!(mark.up_to_created_at_ms, 500);
    assert_eq!(loaded_rcpt.delivered.get(&peer_user), Some(mark));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn append_log_compresses_selectively_across_inline_and_external_and_blocks_zip_bombs() {
    use protocol_types::{
        LogEventRoot, MAX_INLINE_LOG_SEGMENT_BYTES, MAX_LOG_SEGMENT_UNCOMPRESSED_BYTES,
        PayloadCompressionV1, ResourceId, ResourceRef, ResourceWritePolicy, StorageEpoch,
    };
    use replica_kernel::files::{LogBodyRef, LogSegment};

    let (mut host, _, _, _) = new_in_memory_host(109);
    let mut entropy = CounterEntropy::new(10_900);
    let space = SpaceId::from_bytes([0xe1; 32]);
    let summary = host
        .create_space(
            op(1),
            space,
            PROFILE,
            EntryName::new("CompressedLogSpace").unwrap(),
            &mut entropy,
        )
        .unwrap();
    let domain = summary.default_domain;
    let peer = Actor::new(111);
    host.host_mut()
        .session_mut()
        .unwrap()
        .apply_control(
            ControlTransition::InitializeUser {
                genesis: Box::new(peer.genesis.clone()),
                expected_user: peer.subject.user,
                expected_profile: IDENTITY_PROFILE,
            },
            &mut entropy,
        )
        .unwrap();
    host.reauthenticate_caller().unwrap();
    host.set_domain_member(
        op(10),
        domain,
        PROFILE,
        peer.subject.user,
        Some(Role::Editor),
        IntentNonce::from_bytes([0xb1; 32]),
        IntentNonce::from_bytes([0xb2; 32]),
        &mut entropy,
    )
    .unwrap();
    let root_ref = ResourceRef {
        domain,
        resource: summary.root_directory,
    };
    let log_ref = ResourceRef {
        domain,
        resource: ResourceId::from_bytes([0xe2; 32]),
    };
    let genesis = host
        .create_mounted_append_log(
            op(2),
            root_ref,
            EntryName::new("compressed-events").unwrap(),
            log_ref.resource,
            PROFILE,
            ResourceWritePolicy::DomainEditors,
            &mut entropy,
        )
        .unwrap();

    // 1. Small (< 256 B) payload stays uncompressed None + inline.
    let small_payload = br#"{"msg":"hi"}"#.repeat(8);
    assert!(small_payload.len() < 256);
    let seg_small = host
        .append_log_segment(
            log_ref,
            PROFILE,
            StorageEpoch::new(1),
            1,
            LogEventRoot::from_bytes([0x01; 32]),
            &small_payload,
            &[],
            &mut entropy,
        )
        .unwrap();

    // 2. Large compressible payload (> 64 KiB raw) compresses to Zstd and fits inline (< 4 KiB).
    let large_compressible =
        br#"{"kind":"chat","body":"compressible repeated log entry"}\n"#.repeat(2_000);
    assert!(large_compressible.len() > MAX_INLINE_LOG_SEGMENT_BYTES);
    let seg_comp_inline = host
        .append_log_segment(
            log_ref,
            PROFILE,
            StorageEpoch::new(1),
            20,
            LogEventRoot::from_bytes([0x02; 32]),
            &large_compressible,
            &[],
            &mut entropy,
        )
        .unwrap();

    // 3. Large incompressible payload (> 64 KiB) falls back to None + External.
    let incompressible = incompressible_bytes(MAX_INLINE_LOG_SEGMENT_BYTES + 4096, 0xaaaa_bbbb);
    let seg_incomp_ext = host
        .append_log_segment(
            log_ref,
            PROFILE,
            StorageEpoch::new(1),
            1,
            LogEventRoot::from_bytes([0x03; 32]),
            &incompressible,
            &[],
            &mut entropy,
        )
        .unwrap();

    // 4. Hybrid large payload (80 KiB incompressible + 80 KiB compressible) compresses to External (~81 KiB).
    let mut hybrid = incompressible_bytes(80 * 1024, 0xcccc_dddd);
    hybrid.extend_from_slice(&b"{\"pad\":\"compressible tail\"}\n".repeat(3_000));
    let seg_comp_ext = host
        .append_log_segment(
            log_ref,
            PROFILE,
            StorageEpoch::new(1),
            5,
            LogEventRoot::from_bytes([0x04; 32]),
            &hybrid,
            &[],
            &mut entropy,
        )
        .unwrap();

    let summaries = host.list_log_segments(log_ref).unwrap();
    let by_id = |id| summaries.iter().find(|s| s.fact_id == id).unwrap().clone();

    let s1 = by_id(seg_small);
    assert_eq!(s1.compression, PayloadCompressionV1::None);
    assert!(s1.is_inline);
    assert_eq!(
        host.read_log_segment_bytes(log_ref, seg_small).unwrap(),
        small_payload
    );

    let s2 = by_id(seg_comp_inline);
    assert_eq!(s2.compression, PayloadCompressionV1::Zstd);
    assert!(s2.is_inline);
    assert!(s2.byte_len < 4096);
    assert_eq!(
        host.read_log_segment_bytes(log_ref, seg_comp_inline)
            .unwrap(),
        large_compressible
    );

    let s3 = by_id(seg_incomp_ext);
    assert_eq!(s3.compression, PayloadCompressionV1::None);
    assert!(!s3.is_inline);
    assert_eq!(s3.byte_len, incompressible.len() as u64);
    assert_eq!(
        host.read_log_segment_bytes(log_ref, seg_incomp_ext)
            .unwrap(),
        incompressible
    );

    let s4 = by_id(seg_comp_ext);
    assert_eq!(s4.compression, PayloadCompressionV1::Zstd);
    assert!(!s4.is_inline);
    assert!(s4.byte_len > MAX_INLINE_LOG_SEGMENT_BYTES as u64);
    assert!(s4.byte_len < 100 * 1024);
    assert_eq!(
        host.read_log_segment_bytes(log_ref, seg_comp_ext).unwrap(),
        hybrid
    );

    // 5. Over-limit plaintext append is rejected before compression.
    let oversized = vec![0_u8; MAX_LOG_SEGMENT_UNCOMPRESSED_BYTES + 1];
    assert!(matches!(
        host.append_log_segment(
            log_ref,
            PROFILE,
            StorageEpoch::new(1),
            1,
            LogEventRoot::from_bytes([0x05; 32]),
            &oversized,
            &[],
            &mut entropy,
        ),
        Err(ProductError::InvalidInput)
    ));

    // 6. Malicious Zstd zip bomb & empty-output Zstd frame committed by an authorized peer fail closed on read.
    let bomb_plain = vec![0_u8; MAX_LOG_SEGMENT_UNCOMPRESSED_BYTES + 4096];
    let (bomb_codec, bomb_zstd) =
        protocol_crypto::try_compress_payload(&bomb_plain, 1, |_, _| true);
    assert_eq!(bomb_codec, PayloadCompressionV1::Zstd);
    assert!(bomb_zstd.len() < MAX_INLINE_LOG_SEGMENT_BYTES);

    // RFC 8878 single empty Zstd frame (no content checksum): magic + FHD(0x20) + FCS(0x00) + raw empty last block.
    const EMPTY_ZSTD_FRAME: &[u8] = &[0x28, 0xb5, 0x2f, 0xfd, 0x20, 0x00, 0x01, 0x00, 0x00];

    let mut malicious_facts = Vec::new();
    for (idx, malicious_body) in [bomb_zstd.as_ref(), EMPTY_ZSTD_FRAME]
        .into_iter()
        .enumerate()
    {
        let prepared = host
            .with_session_and_objects(|session, _, host_caller| {
                let kernel = session.kernel()?;
                let peer_caller = peer.caller(kernel);
                let proofs = session.cached_resource_seal_proofs(log_ref)?;
                let read = kernel.open_read(&peer_caller, domain, log_ref.resource, &proofs)?;
                let tips = kernel.log_author_tips(&read, peer.subject)?;
                let mut parent_vec = tips.as_slice().to_vec();
                if parent_vec.is_empty() {
                    parent_vec.push(genesis);
                }
                let parents = CanonicalSet::new(parent_vec);
                let plan = kernel.plan_log_append(
                    &peer_caller,
                    log_ref,
                    PROFILE,
                    parents,
                    LogSegment {
                        storage_epoch: StorageEpoch::new(2 + u32::try_from(idx).unwrap()),
                        event_count: 1,
                        event_root: LogEventRoot::from_bytes(
                            [0x10 + u8::try_from(idx).unwrap(); 32],
                        ),
                        compression: PayloadCompressionV1::Zstd,
                        body: LogBodyRef::Inline(malicious_body.to_vec()),
                    },
                )?;
                let phase_handle = kernel.open_phase_secret_handle(host_caller, domain)?;
                let phase_secret = session.load_phase_secret(host_caller, &phase_handle)?;
                Ok::<_, ProductError>(kernel.prepare_log_plan_admission(
                    &peer_caller,
                    &plan,
                    &phase_secret,
                    &peer.device,
                    &mut entropy,
                )?)
            })
            .unwrap();
        let fid = host
            .with_session_and_objects(|session, _, _| {
                Ok::<_, ProductError>(session.commit_admission(prepared, &mut entropy)?)
            })
            .unwrap();
        malicious_facts.push(fid);
    }

    assert!(matches!(
        host.read_log_segment_bytes(log_ref, malicious_facts[0]),
        Err(ProductError::Crypto(_))
    ));
    assert!(matches!(
        host.read_log_segment_bytes(log_ref, malicious_facts[1]),
        Err(ProductError::Rule(RuleError::InvalidResourceMetadata))
    ));
}
