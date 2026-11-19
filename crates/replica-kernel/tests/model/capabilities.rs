use protocol_crypto::{CryptoError, DeviceSigner, DeviceSigningKey, DeviceSigningPurpose};
use protocol_types::*;
use replica_kernel::authority::{DomainChange, Role};
use replica_kernel::identity::DeviceChanges;
use replica_kernel::*;

use super::support::setup_ready as setup;
use super::support::*;

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn tightening_denies_output_before_missing_seal_without_granting_new_power() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);
    let (mut kernel, manager) = setup(&[&alice, &bob, &carol]);
    let grant = domain_record(
        &kernel,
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
    apply_domain(&mut kernel, &grant);
    make_ready(&mut kernel, &alice, &manager, vec![]);
    let alice_caller = alice.caller(&kernel);
    let alice_caller_work = kernel.open_local_work(&alice_caller).unwrap();
    let bob_caller = bob.caller(&kernel);
    let init = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&init).unwrap();
    let reader = kernel
        .open_read(&bob_caller, DOMAIN, RESOURCE, &[])
        .unwrap();
    assert_eq!(kernel.read_fact(&reader, init.id()).unwrap(), &init);
    assert_eq!(
        kernel.file_history(&reader).unwrap().current(),
        Some(init.id())
    );
    let missing = file(&kernel, &alice, vec![init.id()], 2);
    kernel.preserve_work(&alice_caller_work, &missing).unwrap();
    let prepared = kernel.prepare_admission(&alice_caller, &missing).unwrap();
    let remove = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.user,
            role: None,
        },
        vec![init.id(), missing.id()],
        2,
    );
    let id = kernel.observe_domain(DOMAIN, &remove).unwrap();
    assert_eq!(
        kernel.finish_domain(DOMAIN, id, &seal_facts(&[&init, &missing])),
        Err(RuleError::MissingFact(missing.id()))
    );
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().status(),
        ControlStatus::WaitingSeal
    );
    assert_eq!(
        kernel.read_fact(&reader, init.id()),
        Err(RuleError::StaleGeneration)
    );
    assert_eq!(
        kernel.file_history(&reader),
        Err(RuleError::StaleGeneration)
    );
    assert!(matches!(
        kernel.open_read(&bob_caller, DOMAIN, RESOURCE, &[]),
        Err(RuleError::NotAuthorized)
    ));
    assert!(matches!(
        kernel.open_read(&alice_caller, DOMAIN, RESOURCE, &[]),
        Err(RuleError::WaitingSeal)
    ));
    let proofs = [(id, seal_facts(&[&init, &missing]).prove(RESOURCE))];
    assert!(matches!(
        kernel.open_read(&alice_caller, DOMAIN, RESOURCE, &proofs),
        Err(RuleError::MissingFact(id)) if id == missing.id()
    ));
    assert_eq!(
        kernel.commit_admission(prepared),
        Err(RuleError::StaleGeneration)
    );
    assert_eq!(
        kernel.work(&alice_caller_work, missing.id()).unwrap(),
        &missing
    );
    kernel.retain_history_candidate(&missing).unwrap();
    kernel
        .finish_domain(DOMAIN, id, &seal_facts(&[&init, &missing]))
        .unwrap();
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().status(),
        ControlStatus::Ready
    );
    assert!(kernel.authority(DOMAIN).unwrap().is_confirmed(missing.id()));
    let fresh = kernel
        .open_read(&alice_caller, DOMAIN, RESOURCE, &[])
        .unwrap();
    assert_eq!(
        kernel.file_history(&fresh).unwrap().current(),
        Some(missing.id())
    );

    make_ready(&mut kernel, &alice, &manager, vec![]);
    let next_missing = file(&kernel, &alice, vec![missing.id()], 3);
    let add = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: carol.user,
            role: Some(Role::Viewer),
        },
        vec![next_missing.id()],
        3,
    );
    let id = kernel.observe_domain(DOMAIN, &add).unwrap();
    assert!(matches!(
        kernel.open_read(&carol.caller(&kernel), DOMAIN, RESOURCE, &[]),
        Err(RuleError::NotAuthorized)
    ));
    assert_eq!(
        kernel.finish_domain(DOMAIN, id, &seal_facts(&[&next_missing])),
        Err(RuleError::MissingFact(next_missing.id()))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn identity_changes_invalidate_prepared_admission_in_both_commit_orders() {
    let alice = Actor::new(10);
    let second = DeviceSigningKey::generate(&mut Entropy(70)).unwrap();
    let change = user_record(
        &alice,
        alice.genesis.id(),
        DeviceChanges {
            enroll: vec![registration(alice.user, &second, 71)],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        1,
    );
    for commit_first in [true, false] {
        let (mut kernel, _) = setup(&[&alice]);
        let caller = alice.caller(&kernel);
        let caller_work = kernel.open_local_work(&caller).unwrap();
        let init = file(&kernel, &alice, vec![], 1);
        kernel.preserve_work(&caller_work, &init).unwrap();
        let prepared = kernel.prepare_admission(&caller, &init).unwrap();
        if commit_first {
            assert_eq!(kernel.commit_admission(prepared), Ok(init.id()));
            let reader = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
            kernel.observe_user(&change).unwrap();
            assert_eq!(
                kernel.read_fact(&reader, init.id()),
                Err(RuleError::StaleGeneration)
            );
            assert_eq!(
                kernel.file_history(&reader),
                Err(RuleError::StaleGeneration)
            );
            let fresh = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
            assert_eq!(kernel.read_fact(&fresh, init.id()).unwrap(), &init);
            assert_eq!(
                kernel.file_history(&fresh).unwrap().current(),
                Some(init.id())
            );
        } else {
            kernel.observe_user(&change).unwrap();
            assert_eq!(
                kernel.commit_admission(prepared),
                Err(RuleError::StaleGeneration)
            );
        }
        assert_eq!(kernel.work(&caller_work, init.id()).unwrap(), &init);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn unrelated_identity_changes_do_not_become_cross_space_watermarks() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, _) = setup(&[&alice, &bob]);
    let caller = alice.caller(&kernel);
    let init = file(&kernel, &alice, vec![], 1);
    kernel.retain_history_candidate(&init).unwrap();
    let handle = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    let second = DeviceSigningKey::generate(&mut Entropy(70)).unwrap();
    let change = user_record(
        &bob,
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![registration(bob.user, &second, 71)],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        1,
    );
    kernel.observe_user(&change).unwrap();
    assert_eq!(kernel.read_fact(&handle, init.id()).unwrap(), &init);
    assert_eq!(
        kernel.file_history(&handle).unwrap().current(),
        Some(init.id())
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn caller_proofs_resource_scopes_lock_and_kernel_instances_are_not_bearer_ids() {
    struct Impostor(DeviceId);
    impl DeviceSigner for Impostor {
        fn device_id(&self) -> DeviceId {
            self.0
        }
        fn sign_device(
            &self,
            _: DeviceSigningPurpose,
            _: &[u8],
        ) -> Result<Ed25519Signature, CryptoError> {
            Ok(Ed25519Signature::from_bytes([0; 64]))
        }
    }
    let alice = Actor::new(10);
    let (mut kernel, _) = setup(&[&alice]);
    assert!(matches!(
        kernel.authenticate(alice.subject(), &Impostor(alice.subject().device)),
        Err(RuleError::Crypto(CryptoError::InvalidSignature))
    ));
    let caller = alice.caller(&kernel);
    let caller_work = kernel.open_local_work(&caller).unwrap();
    let init = file(&kernel, &alice, vec![], 1);
    kernel.preserve_work(&caller_work, &init).unwrap();
    kernel.retain_history_candidate(&init).unwrap();
    let handle = kernel.open_read(&caller, DOMAIN, RESOURCE, &[]).unwrap();
    let wrong_resource = kernel
        .open_read(&caller, DOMAIN, ResourceId::from_bytes([1; 32]), &[])
        .unwrap();
    assert_eq!(
        kernel.read_fact(&wrong_resource, init.id()),
        Err(RuleError::WrongScope)
    );
    let absent = kernel.file_history(&wrong_resource).unwrap();
    assert!(absent.versions().is_empty());
    assert_eq!(absent.current(), None);
    let mut other = Kernel::new(&mut Entropy(0xf1)).unwrap();
    assert!(matches!(
        other.open_read(&caller, DOMAIN, RESOURCE, &[]),
        Err(RuleError::StaleGeneration)
    ));
    assert_eq!(
        other.read_fact(&handle, init.id()),
        Err(RuleError::StaleGeneration)
    );
    assert_eq!(other.file_history(&handle), Err(RuleError::StaleGeneration));
    let prepared = kernel.prepare_admission(&caller, &init).unwrap();
    assert_eq!(
        other.commit_admission(prepared),
        Err(RuleError::StaleGeneration)
    );
    assert_eq!(
        other.local_work_subject(&caller_work),
        Err(RuleError::StaleGeneration)
    );

    let prepared = kernel.prepare_admission(&caller, &init).unwrap();
    kernel.lock().unwrap();
    assert_eq!(kernel.read_fact(&handle, init.id()), Err(RuleError::Locked));
    assert_eq!(kernel.file_history(&handle), Err(RuleError::Locked));
    assert_eq!(kernel.work(&caller_work, init.id()), Err(RuleError::Locked));
    let unlocked = kernel.unlock(alice.subject(), &alice.device).unwrap();
    let unlocked_work = kernel.open_local_work(&unlocked).unwrap();
    assert_eq!(
        kernel.read_fact(&handle, init.id()),
        Err(RuleError::StaleGeneration)
    );
    assert_eq!(
        kernel.file_history(&handle),
        Err(RuleError::StaleGeneration)
    );
    assert_eq!(
        kernel.commit_admission(prepared),
        Err(RuleError::StaleGeneration)
    );
    assert_eq!(
        kernel.work(&caller_work, init.id()),
        Err(RuleError::StaleGeneration)
    );
    assert_eq!(kernel.work(&unlocked_work, init.id()).unwrap(), &init);
    let fresh = kernel.open_read(&unlocked, DOMAIN, RESOURCE, &[]).unwrap();
    assert_eq!(kernel.read_fact(&fresh, init.id()).unwrap(), &init);
    assert_eq!(
        kernel.file_history(&fresh).unwrap().current(),
        Some(init.id())
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn historical_signers_reopen_only_private_work_not_current_shared_authority() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, _) = setup(&[&alice, &bob]);
    let reference = alice.reference(&kernel);
    let caller = alice.caller(&kernel);
    let own = kernel.open_local_work(&caller).unwrap();
    let mine = file(&kernel, &alice, vec![], 1);
    let mut other_body = file(&kernel, &alice, vec![], 2).body().clone();
    other_body.author = bob.reference(&kernel);
    let others = seal_fact(&kernel, &alice, other_body, &bob.device);
    kernel.preserve_work(&own, &mine).unwrap();
    let bob_work = kernel.open_local_work(&bob.caller(&kernel)).unwrap();
    kernel.preserve_work(&bob_work, &others).unwrap();
    let next_device = DeviceSigningKey::generate(&mut Entropy(70)).unwrap();
    let next_subject = Subject {
        user: alice.user,
        device: next_device.device_id(),
    };
    let next_manager = protocol_crypto::ManagementSigningKey::generate(
        protocol_types::control::ControlScope::User(alice.user),
        &mut Entropy(71),
    )
    .unwrap();
    let retire = user_record(
        &alice,
        alice.genesis.id(),
        DeviceChanges {
            enroll: vec![registration(alice.user, &next_device, 72)],
            retire: CanonicalSet::new(vec![alice.subject().device]),
            next_manager: Some(Appointment::new(1, next_subject, &next_manager).unwrap()),
        },
        1,
    );
    kernel.observe_user(&retire).unwrap();
    assert!(matches!(
        kernel.authenticate(alice.subject(), &alice.device),
        Err(RuleError::DeviceRetired)
    ));
    assert!(matches!(
        kernel.open_read(&caller, DOMAIN, RESOURCE, &[]),
        Err(RuleError::DeviceRetired)
    ));
    assert!(matches!(
        kernel.authenticate_local_work(reference, &bob.device),
        Err(RuleError::WrongSubject)
    ));
    let forged = DeviceRef {
        subject: Subject {
            user: bob.user,
            device: reference.subject.device,
        },
        control: bob.genesis.id(),
    };
    assert!(matches!(
        kernel.authenticate_local_work(forged, &alice.device),
        Err(RuleError::NotAuthorized)
    ));
    let local = kernel
        .authenticate_local_work(reference, &alice.device)
        .unwrap();
    assert_eq!(kernel.work(&local, mine.id()), Ok(&mine));
    assert_eq!(
        kernel.work(&local, others.id()),
        Err(RuleError::NotAuthorized)
    );
    kernel.lock().unwrap();
    assert!(matches!(
        kernel.authenticate_local_work(reference, &alice.device),
        Err(RuleError::Locked)
    ));
    assert_eq!(kernel.work(&local, mine.id()), Err(RuleError::Locked));
    kernel.unlock(bob.subject(), &bob.device).unwrap();
    assert_eq!(
        kernel.work(&local, mine.id()),
        Err(RuleError::StaleGeneration)
    );
    let local = kernel
        .authenticate_local_work(reference, &alice.device)
        .unwrap();
    assert_eq!(kernel.work(&local, mine.id()), Ok(&mine));
}
