use super::*;

fn user(index: u32) -> UserId {
    let mut bytes = [0; 32];
    bytes[..4].copy_from_slice(&index.to_be_bytes());
    UserId::from_bytes(bytes)
}

fn domain(index: u32) -> AccessDomainId {
    let mut bytes = [0; 32];
    bytes[..4].copy_from_slice(&index.to_be_bytes());
    AccessDomainId::from_bytes(bytes)
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn large_scope_reads_share_one_marker_and_identity_updates_visit_only_dependents() {
    let mut index = ScopeDependencies::default();
    let shared = domain(0);
    index.bind(shared, (0..10_000).map(user).collect());
    let overlap = domain(1);
    index.bind(overlap, BTreeSet::from([user(4), user(5)]));
    for id in 2..1_002 {
        index.bind(domain(id), BTreeSet::from([user(10_000 + id)]));
    }

    let before: BTreeMap<_, _> = index
        .scopes
        .keys()
        .map(|id| (*id, index.revision(*id).unwrap().clone()))
        .collect();
    let outputs: Vec<_> = (0..10_000)
        .map(|_| index.revision(shared).unwrap().clone())
        .collect();
    let current = index.revision(shared).unwrap();
    assert!(outputs.iter().all(|revision| revision == current));
    assert_eq!(current.strong_count(), 10_002);
    assert_eq!(
        index.affected(user(4)).collect::<Vec<_>>(),
        [shared, overlap]
    );
    assert_eq!(index.affected(user(99_999)).count(), 0);

    index.invalidate(user(4));
    for (id, previous) in &before {
        assert_eq!(
            index.revision(*id) == Some(previous),
            ![shared, overlap].contains(id)
        );
    }
    assert!(
        outputs
            .iter()
            .all(|old| old != index.revision(shared).unwrap())
    );
    let changed = index.revision(shared).unwrap().clone();
    index.invalidate(user(4));
    assert_ne!(index.revision(shared).unwrap(), &changed);
    index.invalidate(user(99_999));
    assert_eq!(index.revision(domain(2)), before.get(&domain(2)));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn rebinding_drops_old_edges_without_reviving_an_earlier_revision() {
    let mut index = ScopeDependencies::default();
    let first = domain(0);
    let second = domain(1);
    let original_users = BTreeSet::from([user(0), user(1)]);
    index.bind(first, original_users.clone());
    index.bind(second, BTreeSet::from([user(1)]));
    let original = index.revision(first).unwrap().clone();
    index.bind(first, original_users.clone());
    assert_eq!(index.revision(first), Some(&original));

    index.bind(first, BTreeSet::from([user(0), user(2)]));
    let removed = index.revision(first).unwrap().clone();
    assert_ne!(original, removed);
    assert_eq!(index.affected(user(1)).collect::<Vec<_>>(), [second]);
    index.invalidate(user(1));
    assert_eq!(index.revision(first), Some(&removed));

    index.bind(first, original_users);
    assert_ne!(index.revision(first), Some(&original));
    assert_ne!(index.revision(first), Some(&removed));
    assert!(!index.dependents.contains_key(&user(2)));
    assert_eq!(index.affected(user(1)).collect::<Vec<_>>(), [first, second]);
    let restored = index.revision(first).unwrap().clone();
    index.invalidate(user(1));
    assert_ne!(index.revision(first), Some(&restored));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn incremental_scope_dependencies_and_checkpoint_digest_match_full_recomputation() {
    use crate::authority::{DomainChange, DomainGenesis, DomainProposal, DomainRecovery, Role};
    use crate::identity::{DeviceChanges, DeviceRegistration, Identity, UserGenesis, UserRecovery};
    use crate::kernel::Kernel;
    use crate::{Appointment, ControlRecord, DeviceRef, Request, SignedRequest, Subject};
    use identity_root::RecoveryPhrase;
    use protocol_crypto::{
        DeviceSigner, DeviceSigningKey, DomainIndexKey, EntropySource, EntropyUnavailable,
        ManagementSigningKey,
    };
    use protocol_types::codec::WireValue;
    use protocol_types::control::ControlScope;
    use protocol_types::seal::{HistorySeal, HistorySealIndex};
    use protocol_types::{
        CanonicalSet, Ed25519Signature, EndpointId, HistorySealId, IdentityProfileId, IntentNonce,
        ObjectId,
    };

    #[derive(Clone, Copy)]
    struct TestEntropy(u8);

    impl EntropySource for TestEntropy {
        fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            output.fill(self.0);
            self.0 = self.0.wrapping_add(1);
            Ok(())
        }
    }

    struct Actor {
        root: RecoveryPhrase,
        device: DeviceSigningKey,
        user: UserId,
        user_mgr: ManagementSigningKey,
        genesis: UserGenesis,
    }

    impl Actor {
        fn new(seed: u8) -> Self {
            let mut entropy = TestEntropy(seed);
            let root = RecoveryPhrase::generate(&mut entropy).unwrap();
            let user = root.user_id();
            let device = DeviceSigningKey::generate(&mut entropy).unwrap();
            let subject = Subject {
                user,
                device: device.device_id(),
            };
            let user_mgr =
                ManagementSigningKey::generate(ControlScope::User(user), &mut entropy).unwrap();
            let reg = DeviceRegistration::sign(
                user,
                EndpointId::from_bytes([seed.wrapping_add(3); 32]),
                [seed.wrapping_add(4); 32],
                &device,
            )
            .unwrap();
            let genesis = UserGenesis::sign(
                IdentityProfileId::from_bytes([0xa1; 32]),
                reg,
                Appointment::new(0, subject, &user_mgr).unwrap(),
                root.recovery_public_key(),
                &root,
            )
            .unwrap();
            Self {
                root,
                device,
                user,
                user_mgr,
                genesis,
            }
        }

        fn identity(&self) -> Identity {
            Identity::initialize(
                &self.genesis,
                self.user,
                IdentityProfileId::from_bytes([0xa1; 32]),
            )
            .unwrap()
        }

        fn device_ref(&self) -> DeviceRef {
            DeviceRef {
                subject: Subject {
                    user: self.user,
                    device: self.device.device_id(),
                },
                control: self.genesis.id(),
            }
        }
    }

    let check_invariants = |kernel: &Kernel, domain: Option<AccessDomainId>| {
        let expected_digest =
            ObjectId::for_stored_object(&kernel.control_checkpoint().to_canonical_bytes());
        assert_eq!(kernel.control_checkpoint_digest(), expected_digest);
        // Second call hits the cache and returns the exact same digest.
        assert_eq!(kernel.control_checkpoint_digest(), expected_digest);
        if let Some(d) = domain {
            let expected_users = kernel.domains[&d].scope_users();
            assert_eq!(kernel.scope_dependencies.users(d), Some(&expected_users));
        }
    };

    let mut entropy = TestEntropy(1);
    let mut kernel = Kernel::new(&mut entropy).unwrap();
    check_invariants(&kernel, None);

    let alice = Actor::new(10);
    let bob = Actor::new(40);
    let carol = Actor::new(70);
    kernel.add_identity(alice.identity()).unwrap();
    check_invariants(&kernel, None);
    kernel.add_identity(bob.identity()).unwrap();
    check_invariants(&kernel, None);
    kernel.add_identity(carol.identity()).unwrap();
    check_invariants(&kernel, None);

    let domain = AccessDomainId::from_bytes([0xb0; 32]);
    let dom_mgr =
        ManagementSigningKey::generate(ControlScope::Domain(domain), &mut TestEntropy(100))
            .unwrap();
    let dom_gen = DomainGenesis::sign(
        domain,
        alice.device_ref(),
        Appointment::new(0, alice.device_ref().subject, &dom_mgr).unwrap(),
        alice.device_ref(),
        DomainIndexKey::from_bytes(domain, [0xb1; 32]).commitment(),
        IntentNonce::from_bytes([1; 32]),
        &alice.device,
    )
    .unwrap();
    let caller = kernel
        .authenticate(alice.device_ref().subject, &alice.device)
        .unwrap();
    kernel.create_domain(&caller, &dom_gen).unwrap();
    check_invariants(&kernel, Some(domain));

    let sign_domain = |predecessor, nonce_byte, change, seal| {
        ControlRecord::sign(
            SignedRequest::sign(
                Request {
                    scope: ControlScope::Domain(domain),
                    predecessor,
                    term: 0,
                    requester: alice.device_ref(),
                    nonce: IntentNonce::from_bytes([nonce_byte; 32]),
                    action: DomainProposal { change, seal },
                },
                &alice.device,
            )
            .unwrap(),
            alice.device_ref(),
            &dom_mgr,
        )
        .unwrap()
    };

    let empty_seal = HistorySeal::empty(domain);
    let empty_index = HistorySealIndex::empty(domain);

    // 1. Admit bob and carol, then change bob's role.
    let add_bob = sign_domain(
        dom_gen.id(),
        2,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Editor),
        },
        empty_seal,
    );
    let add_bob_id = kernel.observe_domain(domain, &add_bob).unwrap();
    check_invariants(&kernel, Some(domain));
    kernel
        .finish_domain(domain, add_bob_id, &empty_index)
        .unwrap();
    check_invariants(&kernel, Some(domain));

    let add_carol = sign_domain(
        add_bob_id,
        3,
        DomainChange::SetMember {
            user: carol.user,
            role: Some(Role::Viewer),
        },
        empty_seal,
    );
    let add_carol_id = kernel.observe_domain(domain, &add_carol).unwrap();
    check_invariants(&kernel, Some(domain));
    kernel
        .finish_domain(domain, add_carol_id, &empty_index)
        .unwrap();
    check_invariants(&kernel, Some(domain));

    let demote_bob = sign_domain(
        add_carol_id,
        4,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Viewer),
        },
        empty_seal,
    );
    let demote_bob_id = kernel.observe_domain(domain, &demote_bob).unwrap();
    check_invariants(&kernel, Some(domain));
    kernel
        .finish_domain(domain, demote_bob_id, &empty_index)
        .unwrap();
    check_invariants(&kernel, Some(domain));

    // 2. Remove bob (pending -> still in scope) and finish (drops from scope).
    let remove_bob = sign_domain(
        demote_bob_id,
        5,
        DomainChange::SetMember {
            user: bob.user,
            role: None,
        },
        empty_seal,
    );
    let remove_bob_id = kernel.observe_domain(domain, &remove_bob).unwrap();
    check_invariants(&kernel, Some(domain));
    assert!(
        kernel
            .scope_dependencies
            .users(domain)
            .unwrap()
            .contains(&bob.user)
    );
    kernel
        .finish_domain(domain, remove_bob_id, &empty_index)
        .unwrap();
    check_invariants(&kernel, Some(domain));
    assert!(
        !kernel
            .scope_dependencies
            .users(domain)
            .unwrap()
            .contains(&bob.user)
    );

    // 3. Remove carol (pending), immediately re-add carol (pending), finish removal -> carol stays in scope!
    let remove_carol = sign_domain(
        remove_bob_id,
        6,
        DomainChange::SetMember {
            user: carol.user,
            role: None,
        },
        empty_seal,
    );
    let remove_carol_id = kernel.observe_domain(domain, &remove_carol).unwrap();
    check_invariants(&kernel, Some(domain));
    let readd_carol = sign_domain(
        remove_carol_id,
        7,
        DomainChange::SetMember {
            user: carol.user,
            role: Some(Role::Editor),
        },
        empty_seal,
    );
    let readd_carol_id = kernel.observe_domain(domain, &readd_carol).unwrap();
    check_invariants(&kernel, Some(domain));
    kernel
        .finish_domain(domain, remove_carol_id, &empty_index)
        .unwrap();
    check_invariants(&kernel, Some(domain));
    assert!(
        kernel
            .scope_dependencies
            .users(domain)
            .unwrap()
            .contains(&carol.user)
    );
    kernel
        .finish_domain(domain, readd_carol_id, &empty_index)
        .unwrap();
    check_invariants(&kernel, Some(domain));

    // 4. Fork (non-empty seal on sibling branch) + recovery.
    let branch_a = sign_domain(
        readd_carol_id,
        8,
        DomainChange::SetMember {
            user: bob.user,
            role: Some(Role::Editor),
        },
        empty_seal,
    );
    let branch_a_id = kernel.observe_domain(domain, &branch_a).unwrap();
    check_invariants(&kernel, Some(domain));

    let branch_b = sign_domain(
        readd_carol_id,
        9,
        DomainChange::Seal,
        HistorySeal {
            root: HistorySealId::from_bytes([0xee; 32]),
        },
    );
    let branch_b_id = kernel.observe_domain(domain, &branch_b).unwrap();
    check_invariants(&kernel, Some(domain));

    let rec_mgr =
        ManagementSigningKey::generate(ControlScope::Domain(domain), &mut TestEntropy(110))
            .unwrap();
    let recovery = DomainRecovery::sign(
        DomainRecovery {
            domain,
            owner: alice.user,
            parents: CanonicalSet::new(vec![branch_a_id, branch_b_id]),
            selected: readd_carol_id,
            manager: Appointment::new(1, alice.device_ref().subject, &rec_mgr).unwrap(),
            host: alice.device_ref(),
            nonce: IntentNonce::from_bytes([10; 32]),
            signature: Ed25519Signature::from_bytes([0; 64]),
        },
        &alice.root,
    )
    .unwrap();
    kernel.recover_domain(&recovery).unwrap();
    check_invariants(&kernel, Some(domain));

    // 5. User device enrollment + retirement triggering management suspension + user recovery.
    let mut u_ent = TestEntropy(120);
    let alice_dev2 = DeviceSigningKey::generate(&mut u_ent).unwrap();
    let alice_reg2 = DeviceRegistration::sign(
        alice.user,
        EndpointId::from_bytes([0xf1; 32]),
        [0xf2; 32],
        &alice_dev2,
    )
    .unwrap();
    let enroll_rec = ControlRecord::sign(
        SignedRequest::sign(
            Request {
                scope: ControlScope::User(alice.user),
                predecessor: alice.genesis.id(),
                term: 0,
                requester: alice.device_ref(),
                nonce: IntentNonce::from_bytes([11; 32]),
                action: DeviceChanges {
                    enroll: vec![alice_reg2],
                    retire: CanonicalSet::new(vec![]),
                    next_manager: None,
                },
            },
            &alice.device,
        )
        .unwrap(),
        alice.device_ref(),
        &alice.user_mgr,
    )
    .unwrap();
    let enrolled_id = kernel.observe_user(&enroll_rec).unwrap();
    check_invariants(&kernel, Some(domain));

    // Retire alice's original device (which is also the domain's management host) via user recovery.
    let user_rec_mgr =
        ManagementSigningKey::generate(ControlScope::User(alice.user), &mut TestEntropy(130))
            .unwrap();
    let user_rec = UserRecovery::sign(
        CanonicalSet::new(vec![enrolled_id]),
        enrolled_id,
        DeviceChanges {
            enroll: vec![],
            retire: CanonicalSet::new(vec![alice.device.device_id()]),
            next_manager: Some(
                Appointment::new(
                    1,
                    Subject {
                        user: alice.user,
                        device: alice_dev2.device_id(),
                    },
                    &user_rec_mgr,
                )
                .unwrap(),
            ),
        },
        IntentNonce::from_bytes([12; 32]),
        &alice.root,
    )
    .unwrap();
    kernel.recover_user(&user_rec).unwrap();
    assert!(kernel.domains[&domain].management_suspended());
    check_invariants(&kernel, Some(domain));
}
