use protocol_crypto::ManagementSigningKey;
use protocol_types::control::ControlScope;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, Role};
use replica_kernel::files::ResourceMetadata;
use replica_kernel::*;

use super::support::setup_ready as setup;
use super::support::*;

const DELIVERY_ORDERS: [[usize; 3]; 6] = [
    [0, 1, 2],
    [0, 2, 1],
    [1, 0, 2],
    [1, 2, 0],
    [2, 0, 1],
    [2, 1, 0],
];

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn ready_versions_not_branch_depth_determine_order_in_every_delivery_permutation() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut template, manager) = setup(&[&alice, &bob]);
    let grant = domain_record(
        &template,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Editor),
        },
        vec![],
        1,
    );
    apply_domain(&mut template, &grant);
    make_ready(&mut template, &alice, &manager, vec![]);
    let (low, high) = if alice.subject().device < bob.subject().device {
        (&alice, &bob)
    } else {
        (&bob, &alice)
    };
    let a = file(&template, &alice, vec![], 1);
    let b = file(&template, low, vec![a.id()], 2);
    let d = file(&template, high, vec![a.id()], 4);

    for cross_dependency in [false, true] {
        let parents = if cross_dependency {
            vec![b.id(), d.id()]
        } else {
            vec![b.id()]
        };
        let c = file(&template, low, parents, 3);
        let expected = if cross_dependency {
            vec![a.id(), b.id(), d.id(), c.id()]
        } else {
            vec![a.id(), b.id(), c.id(), d.id()]
        };
        let suffix = [&b, &c, &d];
        for order in DELIVERY_ORDERS {
            let (mut kernel, _) = setup(&[&alice, &bob]);
            apply_domain(&mut kernel, &grant);
            make_ready(&mut kernel, &alice, &manager, vec![]);
            kernel.retain_history_candidate(&a).unwrap();
            let caller = alice.caller(&kernel);
            let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
            let mut waiting = Vec::new();
            for event in order {
                waiting.push(suffix[event]);
                loop {
                    let previous = waiting.len();
                    waiting.retain(|fact| match kernel.retain_history_candidate(fact) {
                        Ok(_) => false,
                        Err(RuleError::MissingFact(_)) => true,
                        Err(error) => panic!("order {order:?}: {error}"),
                    });
                    if waiting.len() == previous {
                        break;
                    }
                }
                let visible = kernel.file_history(&reader).unwrap();
                for pending in &waiting {
                    assert!(!visible.versions().contains(&pending.id()));
                }
            }
            assert!(waiting.is_empty());
            let history = kernel.file_history(&reader).unwrap();
            assert_eq!(history.versions(), expected);
            assert_eq!(history.current(), expected.last().copied());
            for fact in [&a, &b, &c, &d] {
                assert_eq!(kernel.read_fact(&reader, fact.id()).unwrap(), fact);
                let selected = kernel
                    .open_file_read(
                        &caller,
                        replica_kernel::FileReadRequest {
                            target: ResourceRef {
                                domain: DOMAIN,
                                resource: RESOURCE,
                            },
                            version: fact.id(),
                            proofs: &[],
                        },
                    )
                    .unwrap();
                assert_eq!(kernel.read_file_version(&selected), Ok(file_version(fact)));
                assert_eq!(kernel.retain_history_candidate(fact), Ok(fact.id()));
            }
            assert_eq!(kernel.file_history(&reader).unwrap(), history);
        }
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn saves_and_restores_follow_the_current_version_without_rewriting_history() {
    let alice = Actor::new(10);
    let (mut kernel, _) = setup(&[&alice]);
    let caller = alice.caller(&kernel);
    let a = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&a).unwrap();
    let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    let first = file(&kernel, &alice, vec![a.id()], 2);
    let second = file(&kernel, &alice, vec![a.id()], 3);
    let (low, high) = if first.id() < second.id() {
        (&first, &second)
    } else {
        (&second, &first)
    };
    kernel.retain_history_candidate(high).unwrap();
    let snapshot = kernel.file_history(&reader).unwrap();
    assert_eq!(snapshot.versions(), [a.id(), high.id()]);

    // A late record can insert before an already displayed record. It does not
    // rewrite that record's parents or turn its snapshot into a live capability.
    kernel.retain_history_candidate(low).unwrap();
    let history = kernel.file_history(&reader).unwrap();
    assert_eq!(history.versions(), [a.id(), low.id(), high.id()]);
    assert_eq!(history.current(), Some(high.id()));
    assert_eq!(snapshot.versions(), [a.id(), high.id()]);

    let edit = file(&kernel, &alice, vec![history.current().unwrap()], 4);
    let prepared = kernel.prepare_admission(&caller, &edit).unwrap();
    kernel.commit_admission(prepared).unwrap();
    assert_eq!(
        kernel.file_history(&reader).unwrap().current(),
        Some(edit.id())
    );

    let before_preview = kernel.file_history(&reader).unwrap();
    assert_eq!(kernel.read_fact(&reader, high.id()).unwrap(), high);
    assert_eq!(kernel.file_history(&reader).unwrap(), before_preview);
    kernel.retain_history_candidate(high).unwrap();
    assert_eq!(kernel.file_history(&reader).unwrap(), before_preview);

    let mut restored = file(&kernel, &alice, vec![edit.id()], 1).body().clone();
    let ResourceMetadata::File(version) = &mut restored.metadata else {
        unreachable!()
    };
    version.content = file_version(high).content.clone();
    version.adopted_from = Some(high.id());
    let restored = seal_fact(&kernel, &alice, restored, &alice.device);
    assert_eq!(file_version(&restored).content, file_version(high).content);
    assert_eq!(restored.body().parents.as_slice(), [edit.id()]);
    assert_eq!(file_version(&restored).adopted_from, Some(high.id()));
    assert_ne!(restored.id(), high.id());
    let prepared = kernel.prepare_admission(&caller, &restored).unwrap();
    kernel.commit_admission(prepared).unwrap();
    let history = kernel.file_history(&reader).unwrap();
    assert_eq!(history.current(), Some(restored.id()));
    assert_eq!(
        history.versions(),
        [a.id(), low.id(), high.id(), edit.id(), restored.id()]
    );
    for fact in [&a, &first, &second, &edit, &restored] {
        assert_eq!(kernel.read_fact(&reader, fact.id()).unwrap(), fact);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn content_ordering_does_not_choose_security_bindings_or_mix_resources() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup(&[&alice, &bob]);
    let caller = alice.caller(&kernel);
    let first = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&first).unwrap();
    let mut other = file(&kernel, &alice, vec![], 2).body().clone();
    other.resource = ResourceId::from_bytes([0xb1; 32]);
    let other = seal_fact(&kernel, &alice, other, &alice.device);
    kernel.retain_history_candidate(&other).unwrap();

    let private_domain = AccessDomainId::from_bytes([0xa1; 32]);
    let private_manager =
        ManagementSigningKey::generate(ControlScope::Domain(private_domain), &mut Entropy(0xe1))
            .unwrap();
    let private_genesis = DomainGenesis::sign(
        private_domain,
        bob.reference(&kernel),
        Appointment::new(0, bob.subject(), &private_manager).unwrap(),
        bob.reference(&kernel),
        protocol_crypto::DomainIndexKey::from_bytes(private_domain, [0x31; 32]).commitment(),
        IntentNonce::from_bytes([0; 32]),
        &bob.device,
    )
    .unwrap();
    kernel
        .create_domain(&bob.caller(&kernel), &private_genesis)
        .unwrap();
    make_ready_in(&mut kernel, &bob, &private_manager, private_domain, vec![]);
    let mut private = file(&kernel, &alice, vec![], 4).body().clone();
    private.domain = private_domain;
    private.author = bob.reference(&kernel);
    private.policy = kernel
        .authority(private_domain)
        .unwrap()
        .current_control()
        .unwrap();
    let ResourceMetadata::File(version) = &mut private.metadata else {
        unreachable!()
    };
    version.content = content_in(private_domain, ObjectId::from_bytes([4; 32]), u64::MAX);
    let private = seal_fact(&kernel, &bob, private, &bob.device);
    kernel.retain_history_candidate(&private).unwrap();
    let private_reader = kernel
        .open_read(&bob.caller(&kernel), private_domain, RESOURCE, &[])
        .unwrap();
    assert_eq!(
        kernel.file_history(&private_reader).unwrap().versions(),
        [private.id()]
    );
    assert!(matches!(
        kernel.open_read(&caller, private_domain, RESOURCE, &[]),
        Err(RuleError::NotAuthorized)
    ));

    let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    let other_reader = kernel
        .open_read(&caller, DOMAIN, other.body().resource, &[])
        .unwrap();
    assert_eq!(
        kernel.file_history(&reader).unwrap().versions(),
        [first.id()]
    );
    assert_eq!(
        kernel.file_history(&other_reader).unwrap().versions(),
        [other.id()]
    );

    let competing = file(&kernel, &alice, vec![], 3);
    kernel.retain_history_candidate(&competing).unwrap();
    assert_eq!(
        kernel.file_history(&reader),
        Err(RuleError::AmbiguousResource)
    );
    let seal_seal = seal_index(&kernel, DOMAIN, vec![first.id()].clone());
    let seal = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::Seal,
        vec![first.id()],
        1,
    );
    apply_sealed_domain(&mut kernel, &seal, &seal_seal);
    let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    assert_eq!(
        kernel.file_history(&reader).unwrap().versions(),
        [first.id()]
    );
    assert_eq!(
        kernel.read_fact(&reader, competing.id()),
        Err(RuleError::ClosedPhase)
    );
    assert!(
        kernel
            .history_seal_index(DOMAIN, &CanonicalSet::new(vec![competing.id()]))
            .is_ok()
    );
}
