use std::rc::Rc;

use identity_root::{RecoveryCard, RecoveryCardBytes};
use peer_workflows::product::{Host, ProductError};
use peer_workflows::{
    IntentError, KeyHostInteraction, RecoveryMaterial, RecoveryMaterialError, RecoveryMaterialHost,
    RecoveryMaterialReceipt, RecoverySetupRequest,
};
use protocol_crypto::{EntropySource, EntropyUnavailable};
use protocol_types::{
    DomainVisibility, EndpointId, EntryName, FileImportId, OperationId, RecoveryTargetId,
    ResourceId, ResourceRef, ResourceWritePolicy, SpaceId,
};
use replica_kernel::RuleError;
use replica_kernel::authority::Role;

#[allow(
    dead_code,
    reason = "shared test fixture or helper included across multiple integration tests"
)]
#[path = "startup/model.rs"]
mod model;
#[path = "support/mod.rs"]
mod support;

use model::{KeyHost, Model};
use support::objects::TestObjects;
use support::{IDENTITY_PROFILE, PROFILE};

const USER: KeyHostInteraction = KeyHostInteraction::UserInitiated;
const TARGET: RecoveryTargetId = RecoveryTargetId::from_bytes([0x91; 32]);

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
        RecoverySetupRequest {
            target: TARGET,
            operation: op(seed),
            profile: IDENTITY_PROFILE,
        },
        EndpointId::from_bytes([seed; 32]),
        USER,
        &mut entropy,
    )
    .unwrap();
    (host, model, keys, cards)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn public_read_mirror_workflow_roundtrip_and_tamper_rejection() {
    let (mut publisher, _, _, _) = new_in_memory_host(1);
    let (mut reader, _, _, _) = new_in_memory_host(2);
    let mut pub_entropy = CounterEntropy::new(11);
    let mut read_entropy = CounterEntropy::new(22);

    let space = SpaceId::from_bytes([0x31; 32]);
    let domain = space.default_domain();
    let created = publisher
        .create_space_with_visibility(
            op(10),
            space,
            PROFILE,
            EntryName::new("Public Release").unwrap(),
            DomainVisibility::PublicRead,
            &mut pub_entropy,
        )
        .unwrap();
    assert_eq!(created.visibility, DomainVisibility::PublicRead);
    assert_eq!(created.role, Some(Role::Owner));

    let file_ref = ResourceRef {
        domain,
        resource: ResourceId::from_bytes([0x32; 32]),
    };
    publisher
        .create_mounted_file_with_policy(
            import_id(11),
            op(12),
            space.root_ref(),
            EntryName::new("readme.txt").unwrap(),
            file_ref,
            PROFILE,
            Some(ResourceWritePolicy::AuthorOnly),
            b"public mirror payload",
            &mut pub_entropy,
        )
        .unwrap();

    // Private domain must refuse public_read_anchor / export_public_read_mirror.
    let priv_space = SpaceId::from_bytes([0x33; 32]);
    publisher
        .create_space(
            op(13),
            priv_space,
            PROFILE,
            EntryName::new("Private Space").unwrap(),
            &mut pub_entropy,
        )
        .unwrap();
    assert!(matches!(
        publisher.export_public_read_mirror(priv_space.default_domain()),
        Err(ProductError::Intent(IntentError::Rule(
            RuleError::NotAuthorized
        )))
    ));

    let anchor = publisher
        .public_read_anchor(domain, EndpointId::from_bytes([1; 32]))
        .unwrap();
    let bundle = publisher.export_public_read_mirror(domain).unwrap();

    // Tampered manifest is rejected before mutating reader state.
    let mut bad_bundle = bundle.clone();
    bad_bundle.manifest.fact_count += 1;
    assert!(
        reader
            .import_public_read_mirror(&anchor, &bad_bundle, &mut read_entropy)
            .is_err()
    );

    // Tampered body object is rejected.
    let mut bad_obj_bundle = bundle.clone();
    bad_obj_bundle.body_objects[0].ciphertext[0] ^= 0xff;
    assert!(
        reader
            .import_public_read_mirror(&anchor, &bad_obj_bundle, &mut read_entropy)
            .is_err()
    );

    // Valid import succeeds for an uninvited reader with role == None.
    let imported = reader
        .import_public_read_mirror(&anchor, &bundle, &mut read_entropy)
        .unwrap();
    assert_eq!(imported.visibility, DomainVisibility::PublicRead);
    assert_eq!(imported.role, None);

    let spaces = reader.list_spaces().unwrap();
    assert_eq!(spaces.len(), 1);
    assert_eq!(spaces[0].space, space);
    assert_eq!(spaces[0].role, None);
    let listing = reader.list_directory(space.root_ref()).unwrap();
    assert_eq!(listing.entries.len(), 1);
    assert_eq!(
        reader.read_file(file_ref).unwrap().bytes,
        b"public mirror payload"
    );
}

#[cfg(target_os = "linux")]
mod durable_tests {
    use local_repository::{FileObjectRepository, SqliteRepository};
    use protocol_types::{
        AccessDomainId, CanonicalSet, DomainControlId, GroupId, IntentNonce, InvitationId,
    };
    use replica_kernel::repository::ObjectRepository;
    use replica_kernel::{
        ControlEvidence, ControlEvidenceKey, ControlStatus, ControlTransition, FileReadRequest,
    };
    use support::durable::Scratch;

    use super::*;

    fn register_user_identity<
        R1: replica_kernel::repository::InstallationRepository,
        O1: ObjectRepository,
        R2: replica_kernel::repository::InstallationRepository,
        O2: ObjectRepository,
    >(
        source: &Host<R1, O1>,
        target: &mut Host<R2, O2>,
        entropy: &mut impl EntropySource,
    ) {
        let subject = source.status().subject.unwrap();
        let head = source
            .host()
            .session()
            .unwrap()
            .kernel()
            .unwrap()
            .identity(subject.user)
            .unwrap()
            .heads()
            .as_slice()[0];
        let ev = source
            .host()
            .session()
            .unwrap()
            .local_control_evidence(ControlEvidenceKey::User(subject.user, head))
            .unwrap()
            .unwrap();
        if let ControlEvidence::UserGenesis(genesis) = ev
            && target
                .host()
                .session()
                .unwrap()
                .kernel()
                .unwrap()
                .identity(subject.user)
                .is_err()
        {
            target
                .host_mut()
                .session_mut()
                .unwrap()
                .apply_control(
                    ControlTransition::InitializeUser {
                        genesis,
                        expected_user: subject.user,
                        expected_profile: IDENTITY_PROFILE,
                    },
                    entropy,
                )
                .unwrap();
            target.reauthenticate_caller().unwrap();
        }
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
            .local_control_evidence_closure([ControlEvidenceKey::Domain(domain, head)])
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
                        let id = DomainControlId::from_object_id(record.object_id());
                        if r_session
                            .local_control_evidence(ControlEvidenceKey::Domain(domain, id))
                            .unwrap()
                            .is_none()
                        {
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
        receiver.reauthenticate_caller().unwrap();
        receiver
            .with_session_and_objects(|session, _, caller| {
                Ok(session.reconcile_domain_materials(caller, domain, entropy)?)
            })
            .unwrap();
        if !pending_seals.is_empty() {
            {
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
            }
            receiver.reauthenticate_caller().unwrap();
            receiver
                .with_session_and_objects(|session, _, caller| {
                    Ok(session.reconcile_domain_materials(caller, domain, entropy)?)
                })
                .unwrap();
        }
    }

    #[test]
    fn group_barriers_and_write_resource_grants_persist_across_sqlite_restart() {
        let scratch = Scratch::new("unified-policy-durable");
        let alice_db = scratch.0.join("alice.sqlite");
        let alice_objs = scratch.0.join("alice-objs");
        let bob_db = scratch.0.join("bob.sqlite");
        let bob_objs = scratch.0.join("bob-objs");
        let mirror_dir = scratch.0.join("mirror");

        let mut alice_keys = KeyHost::default();
        let mut alice_cards = CardHost::default();
        let mut bob_keys = KeyHost::default();
        let mut bob_cards = CardHost::default();
        let mut alice_entropy = CounterEntropy::new(101);
        let mut bob_entropy = CounterEntropy::new(202);

        let mut alice = Host::create_installation(
            SqliteRepository::discover(&alice_db)
                .unwrap()
                .into_repository(),
            |store| FileObjectRepository::create(&alice_objs, store),
            &mut alice_keys,
            &mut alice_cards,
            RecoverySetupRequest {
                target: TARGET,
                operation: op(1),
                profile: IDENTITY_PROFILE,
            },
            EndpointId::from_bytes([1; 32]),
            USER,
            &mut alice_entropy,
        )
        .unwrap();

        let mut bob = Host::create_installation(
            SqliteRepository::discover(&bob_db)
                .unwrap()
                .into_repository(),
            |store| FileObjectRepository::create(&bob_objs, store),
            &mut bob_keys,
            &mut bob_cards,
            RecoverySetupRequest {
                target: TARGET,
                operation: op(2),
                profile: IDENTITY_PROFILE,
            },
            EndpointId::from_bytes([2; 32]),
            USER,
            &mut bob_entropy,
        )
        .unwrap();
        let bob_subj = bob.status().subject.unwrap();
        register_user_identity(&bob, &mut alice, &mut alice_entropy);

        // Test _dir public read mirror export/import on SQLite.
        let pub_space = SpaceId::from_bytes([0x40; 32]);
        alice
            .create_space_with_visibility(
                op(3),
                pub_space,
                PROFILE,
                EntryName::new("Public Dir").unwrap(),
                DomainVisibility::PublicRead,
                &mut alice_entropy,
            )
            .unwrap();
        let pub_file = ResourceRef {
            domain: pub_space.default_domain(),
            resource: ResourceId::from_bytes([0x41; 32]),
        };
        alice
            .create_mounted_file_with_policy(
                import_id(4),
                op(5),
                pub_space.root_ref(),
                EntryName::new("doc.txt").unwrap(),
                pub_file,
                PROFILE,
                None,
                b"dir mirror data",
                &mut alice_entropy,
            )
            .unwrap();
        let pub_anchor = alice
            .public_read_anchor(pub_space.default_domain(), EndpointId::from_bytes([1; 32]))
            .unwrap();
        alice
            .export_public_read_mirror_dir(pub_space.default_domain(), &mirror_dir)
            .unwrap();
        let reader_dir_summary = bob
            .import_public_read_mirror_dir(&pub_anchor, &mirror_dir, &mut bob_entropy)
            .unwrap();
        assert_eq!(reader_dir_summary.role, None);
        assert_eq!(bob.read_file(pub_file).unwrap().bytes, b"dir mirror data");

        // Now test PrivateEncrypted domain with Group barrier and off-chain WriteResource grant + restart.
        let domain = AccessDomainId::from_bytes([0x50; 32]);
        alice
            .create_domain(op(6), domain, PROFILE, &mut alice_entropy)
            .unwrap();
        alice
            .set_domain_member(
                op(7),
                domain,
                PROFILE,
                bob_subj.user,
                Some(Role::Editor),
                IntentNonce::from_bytes([0x10; 32]),
                IntentNonce::from_bytes([0x11; 32]),
                &mut alice_entropy,
            )
            .unwrap();

        let group_id = GroupId::from_bytes([0x55; 32]);
        alice
            .set_domain_group_member(
                op(8),
                domain,
                group_id,
                bob_subj.user,
                true,
                IntentNonce::from_bytes([0x12; 32]),
                &mut alice_entropy,
            )
            .unwrap();
        assert!(
            alice
                .domain_groups(domain)
                .unwrap()
                .get(&group_id)
                .is_some_and(|m| m.contains(&bob_subj.user))
        );

        let dir_ref = ResourceRef {
            domain,
            resource: ResourceId::from_bytes([0x54; 32]),
        };
        alice
            .create_directory(op(20), dir_ref, PROFILE, &mut alice_entropy)
            .unwrap();

        let group_file = ResourceRef {
            domain,
            resource: ResourceId::from_bytes([0x57; 32]),
        };
        let g_v1 = alice
            .create_mounted_file_with_policy(
                import_id(21),
                op(22),
                dir_ref,
                EntryName::new("group.txt").unwrap(),
                group_file,
                PROFILE,
                Some(ResourceWritePolicy::Group(group_id)),
                b"group-init",
                &mut alice_entropy,
            )
            .unwrap()
            .0;

        let target_file = ResourceRef {
            domain,
            resource: ResourceId::from_bytes([0x56; 32]),
        };
        let v1 = alice
            .create_mounted_file_with_policy(
                import_id(9),
                op(10),
                dir_ref,
                EntryName::new("notes.txt").unwrap(),
                target_file,
                PROFILE,
                Some(ResourceWritePolicy::AuthorOnly),
                b"initial",
                &mut alice_entropy,
            )
            .unwrap()
            .0;

        sync_domain_controls_only(&alice, &mut bob, domain, &mut bob_entropy);
        // Transfer group_file & target_file facts and root objects to Bob.
        for (res, ver) in [(group_file, g_v1.version), (target_file, v1.version)] {
            let s_session = alice.host().session().unwrap();
            let s_kernel = s_session.kernel().unwrap();
            let s_caller = alice.caller().unwrap();
            let head = s_kernel
                .authority(domain)
                .unwrap()
                .current_control()
                .unwrap();
            let handle = s_kernel
                .open_read(s_caller, domain, res.resource, &[])
                .unwrap();
            let versions = s_kernel.file_history(&handle).unwrap().versions().to_vec();
            let facts = s_kernel
                .read_disclosable_resource_facts(
                    s_caller,
                    res,
                    head,
                    head,
                    &CanonicalSet::new(versions),
                )
                .unwrap();
            bob.with_session_and_objects(|session, _, _| {
                for f in &facts {
                    session.retain_history_candidate(f, &mut bob_entropy)?;
                }
                Ok(())
            })
            .unwrap();
            let obj = alice
                .with_session_and_objects(|session, objects, caller| {
                    let h = session.kernel()?.open_file_read(
                        caller,
                        FileReadRequest {
                            target: res,
                            version: ver.fact_id(),
                            proofs: &[],
                        },
                    )?;
                    let obj_id = session
                        .kernel()?
                        .read_file_version(&h)?
                        .content
                        .clone()
                        .into_root()
                        .binding()
                        .object_id;
                    Ok(objects.read(obj_id)?.unwrap())
                })
                .unwrap();
            bob.with_session_and_objects(|session, objects, _| {
                session.cache_object(objects, &obj, &mut bob_entropy)?;
                Ok(())
            })
            .unwrap();
        }
        // Transfer dir_ref causal chain so later domain seal completions on Bob have parent facts.
        let mut dir_chain = Vec::new();
        let mut cursor = alice
            .list_directory(dir_ref)
            .unwrap()
            .tips
            .as_slice()
            .to_vec();
        while !cursor.is_empty() {
            let s_session = alice.host().session().unwrap();
            let s_kernel = s_session.kernel().unwrap();
            let s_caller = alice.caller().unwrap();
            let head = s_kernel
                .authority(domain)
                .unwrap()
                .current_control()
                .unwrap();
            let batch = s_kernel
                .read_disclosable_resource_facts(
                    s_caller,
                    dir_ref,
                    head,
                    head,
                    &CanonicalSet::new(cursor),
                )
                .unwrap();
            let mut next_parents = Vec::new();
            for f in batch {
                next_parents.extend_from_slice(f.encrypted.header.context.parents.as_slice());
                dir_chain.push(f);
            }
            cursor = next_parents;
        }
        dir_chain.reverse();
        bob.with_session_and_objects(|session, _, _| {
            for f in &dir_chain {
                session.retain_history_candidate(f, &mut bob_entropy)?;
            }
            Ok(())
        })
        .unwrap();

        // Bob can write Group(group_id) file while active in group_id.
        let g_v2 = bob
            .save_file(
                import_id(23),
                group_file,
                g_v1.version,
                b"group-bob-edit",
                &mut bob_entropy,
            )
            .unwrap();

        // Removing Bob from group_id blocks group_file writes without phase rotation.
        let phase_group_before = alice.domain_summary(domain).unwrap().phase;
        alice
            .set_domain_group_member(
                op(24),
                domain,
                group_id,
                bob_subj.user,
                false,
                IntentNonce::from_bytes([0x14; 32]),
                &mut alice_entropy,
            )
            .unwrap();
        assert_eq!(
            alice.domain_summary(domain).unwrap().phase,
            phase_group_before
        );
        sync_domain_controls_only(&alice, &mut bob, domain, &mut bob_entropy);
        assert!(matches!(
            bob.save_file(
                import_id(25),
                group_file,
                g_v2.version,
                b"group-bob-blocked",
                &mut bob_entropy,
            ),
            Err(
                ProductError::Intent(IntentError::Rule(RuleError::NotAuthorized))
                    | ProductError::Rule(RuleError::NotAuthorized)
            )
        ));

        // Without a grant, Editor Bob cannot write Alice's AuthorOnly file.
        assert!(matches!(
            bob.save_file(
                import_id(11),
                target_file,
                v1.version,
                b"blocked",
                &mut bob_entropy,
            ),
            Err(
                ProductError::Intent(IntentError::Rule(RuleError::NotAuthorized))
                    | ProductError::Rule(RuleError::NotAuthorized)
            )
        ));

        // Alice issues off-chain WriteResource grant; Bob imports it.
        let grant_id = InvitationId::from_bytes([0x66; 32]);
        let grant = alice
            .issue_write_resource_grant(
                domain,
                target_file.resource,
                bob_subj.user,
                grant_id,
                PROFILE,
                None,
                &mut alice_entropy,
            )
            .unwrap();
        let imported_grant = bob
            .import_write_resource_grant(grant, &mut bob_entropy)
            .unwrap();
        assert_eq!(imported_grant.grant_id, grant_id);
        assert!(!imported_grant.revoked);

        // Drop and reopen Bob from SQLite + FileObjectRepository; grant must survive restart!
        drop(bob);
        let mut bob2 = Host::open_existing(
            SqliteRepository::discover(&bob_db)
                .unwrap()
                .into_repository(),
            |_| FileObjectRepository::open(&bob_objs),
            &mut bob_keys,
            USER,
            &mut bob_entropy,
        )
        .unwrap();
        bob2.unlock(bob_subj, &mut bob_keys, USER, &mut bob_entropy)
            .unwrap();
        let listed = bob2.list_write_resource_grants(domain, 0).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].grant_id, grant_id);

        let v2 = bob2
            .save_file(
                import_id(12),
                target_file,
                v1.version,
                b"bob delegated v2",
                &mut bob_entropy,
            )
            .unwrap();
        assert_eq!(
            bob2.read_file(target_file).unwrap().bytes,
            b"bob delegated v2"
        );

        // Alice revokes the grant without bumping domain phase; once synced, Bob is blocked.
        let phase_before = alice.domain_summary(domain).unwrap().phase;
        alice
            .revoke_write_resource_grant(
                op(13),
                domain,
                grant_id,
                IntentNonce::from_bytes([0x13; 32]),
                &mut alice_entropy,
            )
            .unwrap();
        assert_eq!(alice.domain_summary(domain).unwrap().phase, phase_before);

        sync_domain_controls_only(&alice, &mut bob2, domain, &mut bob_entropy);
        assert!(
            bob2.domain_revoked_write_grants(domain)
                .unwrap()
                .contains(&grant_id)
        );
        assert!(matches!(
            bob2.save_file(
                import_id(14),
                target_file,
                v2.version,
                b"after grant revoked",
                &mut bob_entropy,
            ),
            Err(
                ProductError::Intent(IntentError::Rule(RuleError::NotAuthorized))
                    | ProductError::Rule(RuleError::NotAuthorized)
            )
        ));
    }
}
