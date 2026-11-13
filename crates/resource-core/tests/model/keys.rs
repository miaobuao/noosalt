use resource_core::authority::{DomainChange, Role};
use resource_core::identity::{DeviceChanges, DeviceRegistration, UserRecovery};
use resource_core::keys::KeyDistribution;
use resource_core::*;
use resource_crypto::{
    DeviceSigner, DeviceSigningKey, HpkeReceivingKey, ManagementSigningKey, open_key_envelope,
};
use resource_types::control::ControlScope;
use resource_types::*;

use super::support::*;

fn prepare(kernel: &Kernel, owner: &Actor, seed: u8) -> PreparedKeyDistribution {
    kernel
        .prepare_key_distribution(
            &owner.caller(kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([seed; 32]),
            &mut Entropy(seed),
        )
        .unwrap()
}

fn rotate(
    kernel: &Kernel,
    owner: &Actor,
    manager: &resource_crypto::ManagementSigningKey,
    distribution: KeyDistribution,
) -> ControlRecord<resource_core::authority::DomainProposal> {
    domain_record(
        kernel,
        owner,
        owner,
        manager,
        DomainChange::RotateSecret {
            distribution: Box::new(distribution),
        },
        vec![],
        90,
    )
}

fn enroll(kernel: &mut Kernel, owner: &Actor) -> (DeviceSigningKey, HpkeReceivingKey) {
    let mut entropy = Entropy(110);
    let device = DeviceSigningKey::generate(&mut entropy).unwrap();
    let receiving = HpkeReceivingKey::generate(&mut entropy).unwrap();
    let registration = DeviceRegistration::sign(
        owner.user,
        EndpointId::from_bytes([99; 32]),
        receiving.public_key(),
        &device,
    )
    .unwrap();
    let record = user_record(
        owner,
        owner.reference(kernel).control,
        DeviceChanges {
            enroll: vec![registration],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        1,
    );
    kernel.observe_user(&record).unwrap();
    (device, receiving)
}

fn retire(kernel: &mut Kernel, owner: &Actor, device: DeviceId) {
    let record = user_record(
        owner,
        owner.reference(kernel).control,
        DeviceChanges {
            enroll: vec![],
            retire: CanonicalSet::new(vec![device]),
            next_manager: None,
        },
        2,
    );
    kernel.observe_user(&record).unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn signed_complete_distribution_opens_for_every_device_without_online_receivers() {
    let owner = Actor::new(1);
    let reader = Actor::new(20);
    let (mut kernel, manager) = setup(&[&owner, &reader]);
    let (extra, extra_key) = enroll(&mut kernel, &owner);
    let add = domain_record(
        &kernel,
        &owner,
        &owner,
        &manager,
        DomainChange::SetMember {
            user: reader.user,
            role: Some(Role::Viewer),
        },
        vec![],
        1,
    );
    apply_domain(&mut kernel, &add);
    let prepared = prepare(&kernel, &owner, 30);
    assert_eq!(prepared.distribution().plan.recipients.len(), 3);
    assert!(matches!(
        kernel.open_key_publication(&owner.caller(&kernel), &prepared),
        Err(RuleError::WaitingKeys)
    ));
    let record = rotate(&kernel, &owner, &manager, prepared.distribution().clone());
    let id = kernel.observe_domain(DOMAIN, &record).unwrap();
    assert!(matches!(
        kernel.open_key_publication(&owner.caller(&kernel), &prepared),
        Err(RuleError::WaitingSeal)
    ));
    kernel.finish_domain(DOMAIN, id).unwrap();
    let publication = kernel
        .open_key_publication(&owner.caller(&kernel), &prepared)
        .unwrap();
    let received = kernel
        .open_current_phase_secret(&reader.caller(&kernel), DOMAIN, &reader.receiving)
        .unwrap();
    assert_eq!(received.expose_secret(), prepared.secret().expose_secret());
    assert!(matches!(
        kernel.open_current_phase_secret(&reader.caller(&kernel), DOMAIN, &owner.receiving),
        Err(RuleError::Crypto(
            resource_crypto::CryptoError::EnvelopeMismatch
        ))
    ));
    for (subject, key) in [
        (owner.subject(), &owner.receiving),
        (reader.subject(), &reader.receiving),
        (
            Subject {
                user: owner.user,
                device: extra.device_id(),
            },
            &extra_key,
        ),
    ] {
        let envelope = kernel.key_envelope(&publication, subject).unwrap();
        let opened = open_key_envelope(
            &prepared.distribution().plan.context(),
            &envelope.recipient,
            key,
            envelope,
        )
        .unwrap();
        assert_eq!(opened.expose_secret(), prepared.secret().expose_secret());
    }
    assert!(matches!(
        kernel.key_envelope(
            &publication,
            Subject {
                user: reader.user,
                device: DeviceId::from_bytes([0; 32])
            }
        ),
        Err(RuleError::NotAuthorized)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn omission_extra_duplicate_order_and_identity_cut_are_not_complete_recipient_plans() {
    let owner = Actor::new(1);
    let (mut kernel, manager) = setup(&[&owner]);
    enroll(&mut kernel, &owner);
    let prepared = prepare(&kernel, &owner, 30);
    let original = prepared.distribution();
    let heads = kernel.authority(DOMAIN).unwrap().heads();
    for mutation in 0..7 {
        let mut distribution = original.clone();
        match mutation {
            0 => {
                distribution.envelopes.pop();
            }
            1 => distribution
                .envelopes
                .push(distribution.envelopes[0].clone()),
            2 => distribution.envelopes.reverse(),
            3 => {
                distribution.plan.recipients.pop();
                distribution.envelopes.pop();
            }
            4 => {
                distribution.plan.identities.clear();
            }
            5 => distribution.plan.recipients[0].public_key[0] ^= 1,
            _ => {
                distribution
                    .plan
                    .identities
                    .insert(UserId::from_bytes([9; 32]), owner.genesis.id());
            }
        }
        let record = rotate(&kernel, &owner, &manager, distribution);
        assert_eq!(
            kernel.observe_domain(DOMAIN, &record),
            Err(RuleError::RecipientsMismatch)
        );
        assert_eq!(kernel.authority(DOMAIN).unwrap().heads(), heads);
    }
    let mut record = rotate(&kernel, &owner, &manager, original.clone());
    let DomainChange::RotateSecret { distribution } = &mut record.request.body.action.change else {
        unreachable!()
    };
    distribution.envelopes[0].ciphertext[0] ^= 1;
    assert!(matches!(
        kernel.observe_domain(DOMAIN, &record),
        Err(RuleError::Crypto(
            resource_crypto::CryptoError::InvalidSignature
        ))
    ));
    assert_eq!(kernel.authority(DOMAIN).unwrap().heads(), heads);
    let mut wrong_phase = original.clone();
    wrong_phase.plan.phase += 1;
    let record = rotate(&kernel, &owner, &manager, wrong_phase);
    assert_eq!(
        kernel.observe_domain(DOMAIN, &record),
        Err(RuleError::WrongScope)
    );
    assert_eq!(kernel.authority(DOMAIN).unwrap().heads(), heads);

    // A correct signature and exact list are not proof of decryptable bytes.
    let mut corrupt = original.clone();
    corrupt
        .envelopes
        .iter_mut()
        .find(|envelope| envelope.recipient.device == owner.device.device_id())
        .unwrap()
        .ciphertext[0] ^= 1;
    let record = rotate(&kernel, &owner, &manager, corrupt);
    apply_domain(&mut kernel, &record);
    assert!(matches!(
        kernel.open_current_phase_secret(&owner.caller(&kernel), DOMAIN, &owner.receiving),
        Err(RuleError::Crypto(
            resource_crypto::CryptoError::AuthenticationFailed
        ))
    ));
    assert!(matches!(
        kernel.open_key_publication(&owner.caller(&kernel), &prepared),
        Err(RuleError::WaitingKeys)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn retirement_at_each_control_boundary_stops_old_outputs_and_preserves_local_work() {
    let owner = Actor::new(1);
    for cut in 0..4 {
        let (mut kernel, manager) = setup(&[&owner]);
        let (extra, old_key) = enroll(&mut kernel, &owner);
        let work = file(&kernel, &owner, vec![], 1);
        let caller = owner.caller(&kernel);
        let caller_work = kernel.open_local_work(&caller).unwrap();
        kernel.preserve_work(&caller_work, &work).unwrap();
        let admission = kernel.prepare_admission(&caller, &work).unwrap();
        let prepared = prepare(&kernel, &owner, 30);
        let record = rotate(&kernel, &owner, &manager, prepared.distribution().clone());
        if cut == 0 {
            retire(&mut kernel, &owner, extra.device_id());
        }
        let id = kernel.observe_domain(DOMAIN, &record).unwrap();
        if cut == 1 {
            retire(&mut kernel, &owner, extra.device_id());
        }
        kernel.finish_domain(DOMAIN, id).unwrap();
        if cut == 2 {
            retire(&mut kernel, &owner, extra.device_id());
        }
        let publication = kernel.open_key_publication(&caller, &prepared);
        if cut == 3 {
            let publication = publication.unwrap();
            kernel.key_envelope(&publication, owner.subject()).unwrap();
            retire(&mut kernel, &owner, extra.device_id());
            assert!(matches!(
                kernel.key_envelope(&publication, owner.subject()),
                Err(RuleError::StaleGeneration)
            ));
        } else {
            assert!(matches!(publication, Err(RuleError::StaleGeneration)));
        }
        assert_eq!(
            kernel.commit_admission(admission),
            Err(RuleError::StaleGeneration)
        );
        assert_eq!(kernel.work(&caller_work, work.id()).unwrap(), &work);
        // Historical control stays confirmed, but cannot act as current completeness.
        assert_eq!(kernel.observe_domain(DOMAIN, &record), Ok(id));
        assert!(kernel.open_key_publication(&caller, &prepared).is_err());
        assert!(matches!(
            kernel.open_current_phase_secret(&caller, DOMAIN, &owner.receiving),
            Err(RuleError::StaleGeneration)
        ));
        let fresh = prepare(&kernel, &owner, 50);
        assert_eq!(fresh.distribution().plan.recipients.len(), 1);
        assert_ne!(
            prepared.secret().expose_secret(),
            fresh.secret().expose_secret()
        );
        let record = rotate(&kernel, &owner, &manager, fresh.distribution().clone());
        apply_domain(&mut kernel, &record);
        let publication = kernel.open_key_publication(&caller, &fresh).unwrap();
        assert!(matches!(
            kernel.key_envelope(
                &publication,
                Subject {
                    user: owner.user,
                    device: extra.device_id()
                }
            ),
            Err(RuleError::NotAuthorized)
        ));
        let envelope = kernel.key_envelope(&publication, owner.subject()).unwrap();
        assert!(
            open_key_envelope(
                &fresh.distribution().plan.context(),
                &envelope.recipient,
                &old_key,
                envelope
            )
            .is_err()
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn enrollment_replans_but_unrelated_identities_do_not_invalidate_publication() {
    let owner = Actor::new(1);
    let outsider = Actor::new(20);
    let (mut kernel, manager) = setup(&[&owner, &outsider]);
    let prepared = prepare(&kernel, &owner, 30);
    let record = rotate(&kernel, &owner, &manager, prepared.distribution().clone());
    apply_domain(&mut kernel, &record);
    let publication = kernel
        .open_key_publication(&owner.caller(&kernel), &prepared)
        .unwrap();
    enroll(&mut kernel, &outsider);
    kernel.key_envelope(&publication, owner.subject()).unwrap();
    enroll(&mut kernel, &owner);
    assert!(matches!(
        kernel.key_envelope(&publication, owner.subject()),
        Err(RuleError::StaleGeneration)
    ));
    assert!(matches!(
        kernel.open_key_publication(&owner.caller(&kernel), &prepared),
        Err(RuleError::StaleGeneration)
    ));
    let fresh = prepare(&kernel, &owner, 50);
    assert_eq!(fresh.distribution().plan.recipients.len(), 2);
    let record = rotate(&kernel, &owner, &manager, fresh.distribution().clone());
    apply_domain(&mut kernel, &record);
    kernel
        .open_key_publication(&owner.caller(&kernel), &fresh)
        .unwrap();
    let unknown = domain_record(
        &kernel,
        &owner,
        &owner,
        &manager,
        DomainChange::SetMember {
            user: UserId::from_bytes([9; 32]),
            role: Some(Role::Viewer),
        },
        vec![],
        10,
    );
    apply_domain(&mut kernel, &unknown);
    assert!(matches!(
        kernel.prepare_key_distribution(
            &owner.caller(&kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([60; 32]),
            &mut Entropy(60)
        ),
        Err(RuleError::NotAuthorized)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn incomplete_removal_seal_stops_key_output_before_material_arrives() {
    let owner = Actor::new(1);
    let reader = Actor::new(20);
    let (mut kernel, manager) = setup(&[&owner, &reader]);
    let add = domain_record(
        &kernel,
        &owner,
        &owner,
        &manager,
        DomainChange::SetMember {
            user: reader.user,
            role: Some(Role::Viewer),
        },
        vec![],
        1,
    );
    apply_domain(&mut kernel, &add);
    let prepared = prepare(&kernel, &owner, 30);
    let record = rotate(&kernel, &owner, &manager, prepared.distribution().clone());
    apply_domain(&mut kernel, &record);
    let publication = kernel
        .open_key_publication(&owner.caller(&kernel), &prepared)
        .unwrap();
    let work = file(&kernel, &owner, vec![], 1);
    let owner_work = kernel.open_local_work(&owner.caller(&kernel)).unwrap();
    kernel.preserve_work(&owner_work, &work).unwrap();
    let remove = domain_record(
        &kernel,
        &owner,
        &owner,
        &manager,
        DomainChange::SetMember {
            user: reader.user,
            role: None,
        },
        vec![work.id()],
        2,
    );
    let id = kernel.observe_domain(DOMAIN, &remove).unwrap();
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().can_read(reader.user),
        Err(RuleError::NotAuthorized)
    );
    assert!(matches!(
        kernel.open_current_phase_secret(&reader.caller(&kernel), DOMAIN, &reader.receiving),
        Err(RuleError::NotAuthorized)
    ));
    assert!(kernel.key_envelope(&publication, reader.subject()).is_err());
    assert_eq!(
        kernel.finish_domain(DOMAIN, id),
        Err(RuleError::MissingFact(work.id()))
    );
    assert!(matches!(
        kernel.prepare_key_distribution(
            &owner.caller(&kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([50; 32]),
            &mut Entropy(50)
        ),
        Err(RuleError::WaitingSeal)
    ));
    kernel.retain_history_candidate(&work).unwrap();
    kernel.finish_domain(DOMAIN, id).unwrap();
    assert!(
        kernel
            .open_key_publication(&owner.caller(&kernel), &prepared)
            .is_err()
    );
    assert_eq!(
        prepare(&kernel, &owner, 50)
            .distribution()
            .plan
            .recipients
            .len(),
        1
    );
    assert_eq!(kernel.work(&owner_work, work.id()).unwrap(), &work);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn key_control_forks_recovery_and_lock_do_not_reactivate_old_publication() {
    let owner = Actor::new(1);
    let (mut kernel, manager) = setup(&[&owner]);
    let left = prepare(&kernel, &owner, 30);
    let right = prepare(&kernel, &owner, 40);
    let left_record = rotate(&kernel, &owner, &manager, left.distribution().clone());
    let right_record = rotate(&kernel, &owner, &manager, right.distribution().clone());
    let selected = apply_domain(&mut kernel, &left_record);
    let publication = kernel
        .open_key_publication(&owner.caller(&kernel), &left)
        .unwrap();
    apply_domain(&mut kernel, &right_record);
    assert!(kernel.key_envelope(&publication, owner.subject()).is_err());
    assert!(matches!(
        kernel.open_key_publication(&owner.caller(&kernel), &left),
        Err(RuleError::ControlFork)
    ));
    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(70)).unwrap();
    let recovery = recovery(&kernel, &owner, selected, &manager, 1);
    kernel.recover_domain(&recovery).unwrap();
    assert!(matches!(
        kernel.open_key_publication(&owner.caller(&kernel), &left),
        Err(RuleError::WaitingKeys)
    ));
    let fresh = prepare(&kernel, &owner, 50);
    let record = rotate(&kernel, &owner, &manager, fresh.distribution().clone());
    apply_domain(&mut kernel, &record);
    let publication = kernel
        .open_key_publication(&owner.caller(&kernel), &fresh)
        .unwrap();
    kernel.lock().unwrap();
    assert!(matches!(
        kernel.key_envelope(&publication, owner.subject()),
        Err(RuleError::Locked)
    ));
    let caller = kernel.unlock(owner.subject(), &owner.device).unwrap();
    assert!(matches!(
        kernel.key_envelope(&publication, owner.subject()),
        Err(RuleError::StaleGeneration)
    ));
    assert!(matches!(
        kernel.open_key_publication(&caller, &fresh),
        Err(RuleError::StaleGeneration)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovered_identity_cuts_keep_losing_branch_retirements_out_of_recipient_plans() {
    let owner = Actor::new(1);
    for order in [[0, 1], [1, 0]] {
        let (mut kernel, _) = setup(&[&owner]);
        let (extra, _) = enroll(&mut kernel, &owner);
        let base = owner.reference(&kernel).control;
        let other = DeviceSigningKey::generate(&mut Entropy(120)).unwrap();
        let other_key = HpkeReceivingKey::generate(&mut Entropy(121)).unwrap();
        let registration = DeviceRegistration::sign(
            owner.user,
            EndpointId::from_bytes([122; 32]),
            other_key.public_key(),
            &other,
        )
        .unwrap();
        let retire = user_record(
            &owner,
            base,
            DeviceChanges {
                enroll: vec![],
                retire: CanonicalSet::new(vec![extra.device_id()]),
                next_manager: None,
            },
            2,
        );
        let enroll = user_record(
            &owner,
            base,
            DeviceChanges {
                enroll: vec![registration],
                retire: CanonicalSet::new(vec![]),
                next_manager: None,
            },
            3,
        );
        for index in order {
            kernel.observe_user([&retire, &enroll][index]).unwrap();
        }
        let manager =
            ManagementSigningKey::generate(ControlScope::User(owner.user), &mut Entropy(123))
                .unwrap();
        let restore = UserRecovery::sign(
            kernel.identity(owner.user).unwrap().heads(),
            UserControlId::from_object_id(enroll.object_id()),
            DeviceChanges {
                enroll: vec![],
                retire: CanonicalSet::new(vec![]),
                next_manager: Some(Appointment::new(1, owner.subject(), &manager).unwrap()),
            },
            IntentNonce::from_bytes([124; 32]),
            &owner.root,
        )
        .unwrap();
        kernel.recover_user(&restore).unwrap();
        let manager =
            ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(125))
                .unwrap();
        let restore = recovery(
            &kernel,
            &owner,
            kernel.authority(DOMAIN).unwrap().current_control().unwrap(),
            &manager,
            5,
        );
        kernel.recover_domain(&restore).unwrap();
        let prepared = prepare(&kernel, &owner, 50);
        assert_eq!(prepared.distribution().plan.recipients.len(), 2);
        assert!(
            !prepared
                .distribution()
                .plan
                .recipients
                .iter()
                .any(|recipient| recipient.device == extra.device_id())
        );
    }
}
