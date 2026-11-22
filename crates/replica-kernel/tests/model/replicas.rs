use protocol_crypto::{DeviceSigner, DeviceSigningKey, DomainIndexKey, ManagementSigningKey};
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::replication::SessionRole;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, Role};
use replica_kernel::files::{DirectoryChange, FileVersion, ResourceFact, ResourceMetadata};
use replica_kernel::identity::DeviceChanges;
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::*;

use super::support::*;

#[path = "replicas/invalidation.rs"]
mod invalidation;
#[path = "replicas/inventory.rs"]
mod inventory;

const TARGET: ResourceRef = ResourceRef {
    domain: DOMAIN,
    resource: RESOURCE,
};
const DIRECTORY: ResourceId = ResourceId::from_bytes([0xb2; 32]);
const OTHER: ResourceId = ResourceId::from_bytes([0xb3; 32]);

fn setup_members(alice: &Actor, bob: &Actor) -> (Kernel, ManagementSigningKey) {
    let (mut kernel, manager) = setup_ready(&[alice, bob]);
    let grant = domain_record(
        &kernel,
        alice,
        alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Viewer),
        },
        vec![],
        0x60,
    );
    apply_domain(&mut kernel, &grant);
    make_ready(&mut kernel, alice, &manager, vec![]);
    (kernel, manager)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn body_receiving_requires_the_local_members_source_not_the_forwarders_source() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup_ready(&[&alice, &bob]);
    let old = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&old).unwrap();
    let add = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Viewer),
        },
        vec![old.id()],
        0x60,
    );
    apply_sealed_domain(&mut kernel, &add, &seal_facts(&[&old]));
    make_ready(&mut kernel, &alice, &manager, vec![old.id()]);
    let (connection, session) = device_session(&kernel, &bob, &alice, &mut Entropy(0x90)).unwrap();
    let view = kernel
        .open_replica_view(&session, &connection, TARGET, &[])
        .unwrap();
    let sending = kernel
        .open_replica_file_view(view, &connection, old.id())
        .unwrap();
    assert_eq!(
        kernel
            .replica_file_content(&sending, &connection)
            .unwrap()
            .root_id(),
        file_version(&old).content.root_id()
    );
    let intake = kernel
        .open_replica_intake(&session, &connection, TARGET)
        .unwrap();
    assert!(matches!(
        kernel.open_replica_file_intake(intake, &connection, old.id(), &[]),
        Err(RuleError::NotAuthorized)
    ));
}

fn assert_closed(
    kernel: &Kernel,
    view: &ReplicaView,
    connection: &AuthenticatedConnection,
    id: FactId,
) {
    assert_eq!(
        kernel.replica_fact(view, connection, id),
        Err(RuleError::StaleGeneration)
    );
    assert_eq!(
        kernel.replica_inventory(view, connection, ResourceKind::File),
        Err(RuleError::StaleGeneration)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resource_replication_exports_exact_ciphertext_and_canonical_inventory_not_work_or_other_resources()
 {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, _) = setup_members(&alice, &bob);
    let root = file(&kernel, &alice, vec![], 1);
    let other = resource_fact(&kernel, &alice, OTHER, vec![], root.body().metadata.clone());
    kernel.retain_history_candidate(&root).unwrap();
    kernel.retain_history_candidate(&other).unwrap();
    let private_domain = AccessDomainId::from_bytes([0xa1; 32]);
    let private_manager =
        ManagementSigningKey::generate(ControlScope::Domain(private_domain), &mut Entropy(0x70))
            .unwrap();
    let private_genesis = DomainGenesis::sign(
        private_domain,
        alice.reference(&kernel),
        Appointment::new(0, alice.subject(), &private_manager).unwrap(),
        alice.reference(&kernel),
        DomainIndexKey::from_bytes(private_domain, [0x31; 32]).commitment(),
        IntentNonce::from_bytes([0; 32]),
        &alice.device,
    )
    .unwrap();
    kernel
        .create_domain(&alice.caller(&kernel), &private_genesis)
        .unwrap();
    make_ready_in(
        &mut kernel,
        &alice,
        &private_manager,
        private_domain,
        vec![],
    );
    let private = seal_fact(
        &kernel,
        &alice,
        ResourceFact {
            domain: private_domain,
            resource: RESOURCE,
            profile: PROFILE,
            author: alice.reference(&kernel),
            policy: kernel
                .authority(private_domain)
                .unwrap()
                .current_control()
                .unwrap(),
            parents: CanonicalSet::new(vec![]),
            metadata: ResourceMetadata::File(FileVersion {
                content: content_in(private_domain, ObjectId::from_bytes([7; 32]), 7),
                adopted_from: None,
                write_policy: Some(ResourceWritePolicy::DomainEditors),
            }),
            write_grant: None,
        },
        &alice.device,
    );
    kernel.retain_history_candidate(&private).unwrap();
    let work = file(&kernel, &alice, vec![root.id()], 2);
    let work_handle = kernel.open_local_work(&alice.caller(&kernel)).unwrap();
    kernel.preserve_work(&work_handle, &work).unwrap();
    let (connection, session) = device_session(&kernel, &alice, &bob, &mut Entropy(0x90)).unwrap();
    let view = kernel
        .open_replica_view(&session, &connection, TARGET, &[])
        .unwrap();
    assert_eq!(view.target(), TARGET);
    assert_eq!(
        kernel
            .replica_fact(&view, &connection, root.id())
            .unwrap()
            .to_canonical_bytes(),
        root.original().to_canonical_bytes()
    );
    assert_eq!(
        kernel.replica_inventory(&view, &connection, ResourceKind::File),
        Ok(CanonicalSet::new(vec![root.id()]))
    );
    let unknown = FactId::from_object_id(ObjectId::from_bytes([0xff; 32]));
    for id in [other.id(), private.id(), work.id(), unknown] {
        assert_eq!(
            kernel.replica_fact(&view, &connection, id),
            Err(RuleError::NotAuthorized)
        );
        let scope = kernel
            .open_replica_view(&session, &connection, TARGET, &[])
            .unwrap();
        assert!(matches!(
            kernel.open_replica_file_view(scope, &connection, id),
            Err(RuleError::NotAuthorized)
        ));
    }
    assert!(matches!(
        kernel.open_replica_view(
            &session,
            &connection,
            ResourceRef {
                domain: private_domain,
                resource: RESOURCE
            },
            &[]
        ),
        Err(RuleError::NotAuthorized)
    ));
    let child = file(&kernel, &alice, vec![root.id()], 3);
    kernel.retain_history_candidate(&child).unwrap();
    kernel.retain_history_candidate(&child).unwrap();
    let checkpoint = kernel.control_checkpoint();
    assert_eq!(
        kernel.replica_inventory(&view, &connection, ResourceKind::File),
        Ok(CanonicalSet::new(vec![root.id(), child.id()]))
    );
    assert_eq!(
        kernel.replica_fact(&view, &connection, child.id()),
        Ok(child.original())
    );
    assert_eq!(
        kernel.replica_inventory(&view, &connection, ResourceKind::Directory),
        Err(RuleError::NotAuthorized)
    );
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    assert_eq!(kernel.work(&work_handle, work.id()), Ok(&work));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn metadata_views_never_survive_their_connection_or_issuing_session_and_cannot_migrate() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, _) = setup_members(&alice, &bob);
    let root = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&root).unwrap();
    for close in 0..4 {
        let (mut connection, mut session) =
            device_session(&kernel, &alice, &bob, &mut Entropy(0x90 + close * 2)).unwrap();
        let view = kernel
            .open_replica_view(&session, &connection, TARGET, &[])
            .unwrap();
        let other = AuthenticatedConnection::new(
            alice.genesis.device.endpoint,
            bob.genesis.device.endpoint,
            SessionRole::Initiator,
        );
        assert_closed(&kernel, &view, &other, root.id());
        match close {
            0 => {
                session.close();
                assert_closed(&kernel, &view, &connection, root.id());
            }
            1 => {
                drop(session);
                assert_closed(&kernel, &view, &connection, root.id());
            }
            2 => {
                connection.close();
                assert_closed(&kernel, &view, &connection, root.id());
            }
            _ => {
                drop(connection);
            }
        }
        assert_closed(&kernel, &view, &other, root.id());
        // A fresh credential cannot revive a view of a closed or dropped one.
        let (fresh_connection, fresh_session) =
            device_session(&kernel, &alice, &bob, &mut Entropy(0xa0 + close * 2)).unwrap();
        assert_closed(&kernel, &view, &fresh_connection, root.id());
        assert!(
            kernel
                .open_replica_view(&fresh_session, &fresh_connection, TARGET, &[])
                .is_ok()
        );
    }
    let (connection, session) = device_session(&kernel, &alice, &bob, &mut Entropy(0xb0)).unwrap();
    let view = kernel
        .open_replica_view(&session, &connection, TARGET, &[])
        .unwrap();
    let foreign = Kernel::new(&mut Entropy(0xf1)).unwrap();
    assert_closed(&foreign, &view, &connection, root.id());
    kernel.lock().unwrap();
    assert_eq!(
        kernel.replica_fact(&view, &connection, root.id()),
        Err(RuleError::Locked)
    );
    kernel.unlock(alice.subject(), &alice.device).unwrap();
    assert_closed(&kernel, &view, &connection, root.id());
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn authenticated_nonmembers_cannot_fetch_as_either_replication_participant() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (kernel, _) = setup_ready(&[&alice, &bob]);
    for (local, peer) in [(&alice, &bob), (&bob, &alice)] {
        let (connection, session) =
            device_session(&kernel, local, peer, &mut Entropy(0x90)).unwrap();
        assert_eq!(
            kernel.check_device_session(&session, &connection),
            Ok(peer.subject())
        );
        assert!(matches!(
            kernel.open_replica_view(&session, &connection, TARGET, &[]),
            Err(RuleError::NotAuthorized)
        ));
        assert!(matches!(
            kernel.open_replica_intake(&session, &connection, TARGET),
            Err(RuleError::NotAuthorized)
        ));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn scope_proof_serves_one_resource_without_completing_the_domain() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup_members(&alice, &bob);
    let root = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&root).unwrap();
    let missing = resource_fact(&kernel, &alice, OTHER, vec![], root.body().metadata.clone());
    let index = seal_facts(&[&root, &missing]);
    let record = domain_record_with_seal(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        &index,
        0x61,
    );
    let control = kernel.observe_domain(DOMAIN, &record).unwrap();
    let proofs = [(control, index.prove(RESOURCE))];
    let (connection, session) = device_session(&kernel, &alice, &bob, &mut Entropy(0x90)).unwrap();
    assert!(matches!(
        kernel.open_replica_view(&session, &connection, TARGET, &[]),
        Err(RuleError::WaitingSeal)
    ));
    let view = kernel
        .open_replica_view(&session, &connection, TARGET, &proofs)
        .unwrap();
    let snapshot = kernel
        .open_replica_inventory_snapshot(&view, &connection, ResourceKind::File)
        .unwrap();
    let cursor = snapshot.cursor();
    assert_eq!(
        inventory::page(&kernel, &snapshot, &connection, &cursor),
        Ok(vec![root.id()])
    );
    let checkpoint = kernel.control_checkpoint();
    assert_eq!(
        kernel.replica_fact(&view, &connection, root.id()),
        Ok(root.original())
    );
    assert_eq!(
        kernel.replica_inventory(&view, &connection, ResourceKind::File),
        Ok(CanonicalSet::new(vec![root.id()]))
    );
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    assert_eq!(
        kernel.finish_domain(DOMAIN, control, &index),
        Err(RuleError::MissingFact(missing.id()))
    );
    kernel.retain_history_candidate(&missing).unwrap();
    kernel.finish_domain(DOMAIN, control, &index).unwrap();
    assert_closed(&kernel, &view, &connection, root.id());
    assert_eq!(
        inventory::page(&kernel, &snapshot, &connection, &cursor),
        Err(RuleError::StaleGeneration)
    );
    assert!(
        kernel
            .open_replica_view(&session, &connection, TARGET, &[])
            .is_ok()
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn old_source_disclosure_is_required_and_inventory_cannot_hide_unreadable_contributors() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup_ready(&[&alice, &bob]);
    let old = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&old).unwrap();
    let grant = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Viewer),
        },
        vec![old.id()],
        0x60,
    );
    apply_sealed_domain(&mut kernel, &grant, &seal_facts(&[&old]));
    make_ready(&mut kernel, &alice, &manager, vec![]);
    let current = file(&kernel, &alice, vec![old.id()], 2);
    kernel.retain_history_candidate(&current).unwrap();
    let (connection, session) = device_session(&kernel, &alice, &bob, &mut Entropy(0x90)).unwrap();
    let view = kernel
        .open_replica_view(&session, &connection, TARGET, &[])
        .unwrap();
    assert_eq!(
        kernel.replica_fact(&view, &connection, current.id()),
        Ok(current.original())
    );
    assert_eq!(
        kernel.replica_fact(&view, &connection, old.id()),
        Err(RuleError::NotAuthorized)
    );
    assert_eq!(
        kernel.replica_inventory(&view, &connection, ResourceKind::File),
        Err(RuleError::NotAuthorized)
    );
    assert!(matches!(
        kernel.open_replica_inventory_snapshot(&view, &connection, ResourceKind::File),
        Err(RuleError::NotAuthorized)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn pending_removal_stops_output_for_both_participants_before_full_seal_completion() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup_members(&alice, &bob);
    let root = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&root).unwrap();
    let a = device_session(&kernel, &alice, &bob, &mut Entropy(0x90)).unwrap();
    let b = device_session(&kernel, &bob, &alice, &mut Entropy(0x92)).unwrap();
    let a_view = kernel.open_replica_view(&a.1, &a.0, TARGET, &[]).unwrap();
    let b_view = kernel.open_replica_view(&b.1, &b.0, TARGET, &[]).unwrap();
    let a_intake = kernel.open_replica_intake(&a.1, &a.0, TARGET).unwrap();
    let b_intake = kernel.open_replica_intake(&b.1, &b.0, TARGET).unwrap();
    let missing = file(&kernel, &alice, vec![root.id()], 2);
    let index = seal_facts(&[&root, &missing]);
    let removal = domain_record_with_seal(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: None,
        },
        &index,
        0x61,
    );
    let id = kernel.observe_domain(DOMAIN, &removal).unwrap();
    let proofs = [(id, index.prove(RESOURCE))];
    for (view, (connection, session)) in [(&a_view, &a), (&b_view, &b)] {
        assert!(kernel.check_device_session(session, connection).is_ok());
        assert_closed(&kernel, view, connection, root.id());
        assert!(matches!(
            kernel.open_replica_view(session, connection, TARGET, &proofs),
            Err(RuleError::NotAuthorized)
        ));
        assert!(matches!(
            kernel.open_replica_intake(session, connection, TARGET),
            Err(RuleError::NotAuthorized)
        ));
    }
    for (intake, connection) in [(&a_intake, &a.0), (&b_intake, &b.0)] {
        assert_eq!(
            kernel.missing_replica_facts(intake, connection, &CanonicalSet::new(vec![])),
            Err(RuleError::StaleGeneration)
        );
    }
    assert_eq!(
        kernel.finish_domain(DOMAIN, id, &index),
        Err(RuleError::MissingFact(missing.id()))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn incoming_metadata_scope_has_the_same_session_connection_lock_and_instance_barriers() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, _) = setup_members(&alice, &bob);
    let inventory = CanonicalSet::new(vec![]);
    for close in 0..4 {
        let (mut connection, mut session) =
            device_session(&kernel, &alice, &bob, &mut Entropy(0x90 + close * 2)).unwrap();
        let intake = kernel
            .open_replica_intake(&session, &connection, TARGET)
            .unwrap();
        assert_eq!(
            kernel.missing_replica_facts(&intake, &connection, &inventory),
            Ok(inventory.clone())
        );
        let stale = |connection: &AuthenticatedConnection| {
            assert_eq!(
                kernel.missing_replica_facts(&intake, connection, &inventory),
                Err(RuleError::StaleGeneration)
            );
        };
        match close {
            0 => {
                session.close();
                stale(&connection);
            }
            1 => {
                drop(session);
                stale(&connection);
            }
            2 => {
                connection.close();
                stale(&connection);
            }
            _ => drop(connection),
        }
        let (fresh_connection, fresh_session) =
            device_session(&kernel, &alice, &bob, &mut Entropy(0xa0 + close * 2)).unwrap();
        assert_eq!(
            kernel.missing_replica_facts(&intake, &fresh_connection, &inventory),
            Err(RuleError::StaleGeneration)
        );
        assert!(
            kernel
                .open_replica_intake(&fresh_session, &fresh_connection, TARGET)
                .is_ok()
        );
    }
    let (connection, session) = device_session(&kernel, &alice, &bob, &mut Entropy(0xb0)).unwrap();
    let intake = kernel
        .open_replica_intake(&session, &connection, TARGET)
        .unwrap();
    let foreign = Kernel::new(&mut Entropy(0xf1)).unwrap();
    assert_eq!(
        foreign.missing_replica_facts(&intake, &connection, &inventory),
        Err(RuleError::StaleGeneration)
    );
    kernel.lock().unwrap();
    assert_eq!(
        kernel.missing_replica_facts(&intake, &connection, &inventory),
        Err(RuleError::Locked)
    );
    kernel.unlock(alice.subject(), &alice.device).unwrap();
    assert_eq!(
        kernel.missing_replica_facts(&intake, &connection, &inventory),
        Err(RuleError::StaleGeneration)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn directory_inventory_and_ciphertext_do_not_grant_its_referenced_file() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, _) = setup_members(&alice, &bob);
    let file = file(&kernel, &alice, vec![], 1);
    let init = resource_fact(
        &kernel,
        &alice,
        DIRECTORY,
        vec![],
        ResourceMetadata::Directory(DirectoryChange::Initialize {
            write_policy: ResourceWritePolicy::DomainEditors,
        }),
    );
    kernel.retain_history_candidate(&init).unwrap();
    kernel.retain_history_candidate(&file).unwrap();
    let entry = resource_fact(
        &kernel,
        &alice,
        DIRECTORY,
        vec![init.id()],
        ResourceMetadata::Directory(DirectoryChange::Create {
            entry: EntryId::from_bytes([1; 32]),
            name: EntryName::new("file").unwrap(),
            target: TARGET,
        }),
    );
    kernel.retain_history_candidate(&entry).unwrap();
    let (connection, session) = device_session(&kernel, &alice, &bob, &mut Entropy(0x90)).unwrap();
    let view = kernel
        .open_replica_view(
            &session,
            &connection,
            ResourceRef {
                domain: DOMAIN,
                resource: DIRECTORY,
            },
            &[],
        )
        .unwrap();
    assert_eq!(
        kernel.replica_inventory(&view, &connection, ResourceKind::Directory),
        Ok(CanonicalSet::new(vec![init.id(), entry.id()]))
    );
    assert_eq!(
        kernel.replica_fact(&view, &connection, entry.id()),
        Ok(entry.original())
    );
    assert_eq!(
        kernel.replica_fact(&view, &connection, file.id()),
        Err(RuleError::NotAuthorized)
    );
    assert!(matches!(
        kernel.open_replica_file_view(view, &connection, init.id()),
        Err(RuleError::NotAuthorized)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn a_current_member_can_forward_a_retired_authors_confirmed_original_without_resigning_it() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);
    let (mut kernel, manager) = setup_ready(&[&alice, &bob, &carol]);
    for (actor, role, nonce) in [(&bob, Role::Editor, 0x60), (&carol, Role::Viewer, 0x61)] {
        let record = domain_record(
            &kernel,
            &alice,
            &alice,
            &manager,
            DomainChange::SetMember {
                user: actor.user,
                role: Some(role),
            },
            vec![],
            nonce,
        );
        apply_domain(&mut kernel, &record);
    }
    make_ready(&mut kernel, &alice, &manager, vec![]);
    let fact = file(&kernel, &bob, vec![], 1);
    kernel.retain_history_candidate(&fact).unwrap();
    let index = seal_facts(&[&fact]);
    let seal = domain_record_with_seal(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        &index,
        0x62,
    );
    apply_sealed_domain(&mut kernel, &seal, &index);
    assert!(kernel.authority(DOMAIN).unwrap().is_confirmed(fact.id()));
    let (connection, session) =
        device_session(&kernel, &alice, &carol, &mut Entropy(0x90)).unwrap();
    let old = kernel
        .open_replica_view(&session, &connection, TARGET, &[])
        .unwrap();
    let snapshot = kernel
        .open_replica_inventory_snapshot(&old, &connection, ResourceKind::File)
        .unwrap();
    let next = DeviceSigningKey::generate(&mut Entropy(0x80)).unwrap();
    let next_manager =
        ManagementSigningKey::generate(ControlScope::User(bob.user), &mut Entropy(0x81)).unwrap();
    let retirement = user_record(
        &bob,
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![registration(bob.user, &next, 0x82)],
            retire: CanonicalSet::new(vec![bob.subject().device]),
            next_manager: Some(
                Appointment::new(
                    1,
                    Subject {
                        user: bob.user,
                        device: next.device_id(),
                    },
                    &next_manager,
                )
                .unwrap(),
            ),
        },
        0x83,
    );
    kernel.observe_user(&retirement).unwrap();
    assert_closed(&kernel, &old, &connection, fact.id());
    assert_eq!(
        inventory::page(&kernel, &snapshot, &connection, &snapshot.cursor()),
        Err(RuleError::StaleGeneration)
    );
    assert_eq!(
        kernel.check_device_session(&session, &connection),
        Ok(carol.subject())
    );
    let fresh = kernel
        .open_replica_view(&session, &connection, TARGET, &[])
        .unwrap();
    assert_eq!(
        kernel.replica_fact(&fresh, &connection, fact.id()),
        Ok(fact.original())
    );
    assert_eq!(
        kernel.replica_inventory(&fresh, &connection, ResourceKind::File),
        Ok(CanonicalSet::new(vec![fact.id()]))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn retirement_preserves_unconfirmed_originals_but_never_reopens_them_as_current_history() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);
    for arrive_before_retirement in [false, true] {
        let (mut kernel, manager) = setup_ready(&[&alice, &bob, &carol]);
        for (actor, role, nonce) in [(&bob, Role::Editor, 0x60), (&carol, Role::Viewer, 0x61)] {
            let record = domain_record(
                &kernel,
                &alice,
                &alice,
                &manager,
                DomainChange::SetMember {
                    user: actor.user,
                    role: Some(role),
                },
                vec![],
                nonce,
            );
            apply_domain(&mut kernel, &record);
        }
        make_ready(&mut kernel, &alice, &manager, vec![]);
        let root = file(&kernel, &alice, vec![], 1);
        kernel.retain_history_candidate(&root).unwrap();
        let index = seal_facts(&[&root]);
        let seal = domain_record_with_seal(
            &kernel,
            &alice,
            &alice,
            &manager,
            DomainChange::Seal,
            &index,
            0x62,
        );
        apply_sealed_domain(&mut kernel, &seal, &index);
        let offline = file(&kernel, &bob, vec![root.id()], 2);
        let descendant = file(&kernel, &alice, vec![offline.id()], 3);
        let concurrent = file(&kernel, &alice, vec![root.id()], 4);
        let local = kernel.open_local_work(&bob.caller(&kernel)).unwrap();
        kernel.preserve_work(&local, &offline).unwrap();
        let alice_work = kernel.open_local_work(&alice.caller(&kernel)).unwrap();
        kernel.preserve_work(&alice_work, &descendant).unwrap();
        if arrive_before_retirement {
            kernel.retain_history_candidate(&offline).unwrap();
            kernel.retain_history_candidate(&descendant).unwrap();
        }
        let next = DeviceSigningKey::generate(&mut Entropy(0x80)).unwrap();
        let next_manager =
            ManagementSigningKey::generate(ControlScope::User(bob.user), &mut Entropy(0x81))
                .unwrap();
        let retirement = user_record(
            &bob,
            bob.genesis.id(),
            DeviceChanges {
                enroll: vec![registration(bob.user, &next, 0x82)],
                retire: CanonicalSet::new(vec![bob.subject().device]),
                next_manager: Some(
                    Appointment::new(
                        1,
                        Subject {
                            user: bob.user,
                            device: next.device_id(),
                        },
                        &next_manager,
                    )
                    .unwrap(),
                ),
            },
            0x83,
        );
        kernel.observe_user(&retirement).unwrap();
        for fact in [&offline, &descendant, &concurrent] {
            kernel.retain_history_candidate(fact).unwrap();
        }
        assert_eq!(kernel.work(&local, offline.id()), Ok(&offline));
        assert_eq!(
            kernel.work_disposition(&local, offline.id()),
            Ok(WorkDisposition::LocalOnly)
        );
        assert_eq!(kernel.work(&alice_work, descendant.id()), Ok(&descendant));
        assert_eq!(
            kernel.work_disposition(&alice_work, descendant.id()),
            Ok(WorkDisposition::NeedsRepublication)
        );
        assert!(matches!(
            kernel.plan_file_version(
                &alice.caller(&kernel),
                &replica_kernel::files::FileVersionProposal {
                    target: TARGET,
                    profile: PROFILE,
                    parents: CanonicalSet::new(vec![offline.id()]),
                    version: file_version(&concurrent).clone(),
                }
            ),
            Err(RuleError::ClosedPhase)
        ));
        let reader = kernel
            .open_read(&alice.caller(&kernel), DOMAIN, RESOURCE, &[])
            .unwrap();
        assert_eq!(
            kernel.file_history(&reader).unwrap().versions(),
            &[root.id(), concurrent.id()]
        );
        let (connection, session) =
            device_session(&kernel, &alice, &carol, &mut Entropy(0x90)).unwrap();
        let view = kernel
            .open_replica_view(&session, &connection, TARGET, &[])
            .unwrap();
        for fact in [&offline, &descendant] {
            assert_eq!(
                kernel.read_fact(&reader, fact.id()),
                Err(RuleError::ClosedPhase)
            );
            assert_eq!(
                kernel.replica_fact(&view, &connection, fact.id()),
                Err(RuleError::NotAuthorized)
            );
            assert!(matches!(
                kernel.open_file_read(
                    &alice.caller(&kernel),
                    FileReadRequest {
                        target: TARGET,
                        version: fact.id(),
                        proofs: &[],
                    }
                ),
                Err(RuleError::ClosedPhase)
            ));
        }
        assert_eq!(
            kernel.replica_inventory(&view, &connection, ResourceKind::File),
            Ok(CanonicalSet::new(vec![root.id(), concurrent.id()]))
        );
    }
}
