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
