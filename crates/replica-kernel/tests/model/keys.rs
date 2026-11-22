use protocol_crypto::{
    DeviceSigner, DeviceSigningKey, DomainIndexKey, HpkeReceivingKey, ManagementSigningKey,
    open_index_envelope, open_key_envelope, seal_index_envelope,
};
use protocol_types::control::ControlScope;
use protocol_types::envelope::KeyEnvelopeShardV1;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, Role};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration, UserRecovery};
use replica_kernel::keys::{KeyDistribution, KeyDistributionPayload};

fn inline_shard(dist: &KeyDistribution) -> &KeyEnvelopeShardV1 {
    dist.inline_shard().expect("expected inline shard")
}

fn inline_shard_mut(dist: &mut KeyDistribution) -> &mut KeyEnvelopeShardV1 {
    match &mut dist.payload {
        KeyDistributionPayload::Inline(shard) => shard,
        KeyDistributionPayload::External | KeyDistributionPayload::PublicRead(_) => {
            panic!("expected inline shard")
        }
    }
}
use replica_kernel::*;

use super::support::*;

fn prepare(kernel: &Kernel, owner: &Actor, seed: u8) -> PreparedKeyDistribution {
    kernel
        .prepare_key_distribution(
            &owner.caller(kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([seed; 32]),
            &protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
            &mut Entropy(seed),
        )
        .unwrap()
}

fn rotate(
    kernel: &Kernel,
    owner: &Actor,
    manager: &protocol_crypto::ManagementSigningKey,
    distribution: KeyDistribution,
) -> ControlRecord<replica_kernel::authority::DomainProposal> {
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
    let outsider = Actor::new(40);
    let (mut kernel, manager) = setup(&[&owner, &reader, &outsider]);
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
    assert_eq!(prepared.distribution().recipient_count, 3);
    assert!(matches!(
        kernel.open_key_publication(&owner.caller(&kernel), DOMAIN),
        Err(RuleError::WaitingKeys)
    ));
    let record = rotate(&kernel, &owner, &manager, prepared.distribution().clone());
    let id = kernel.observe_domain(DOMAIN, &record).unwrap();
    assert!(matches!(
        kernel.open_key_publication(&owner.caller(&kernel), DOMAIN),
        Err(RuleError::WaitingSeal)
    ));
    kernel
        .finish_domain(
            DOMAIN,
            id,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    let publication = kernel
        .open_key_publication(&owner.caller(&kernel), DOMAIN)
        .unwrap();
    let reader_publication = kernel
        .open_key_publication(&reader.caller(&kernel), DOMAIN)
        .unwrap();
    assert!(matches!(
        kernel.open_key_publication(&outsider.caller(&kernel), DOMAIN),
        Err(RuleError::NotAuthorized)
    ));
    let received = kernel
        .open_current_phase_secret(&reader.caller(&kernel), DOMAIN, &reader.receiving)
        .unwrap();
    assert_eq!(received.expose_secret(), prepared.secret().expose_secret());
    assert!(matches!(
        kernel.open_current_phase_secret(&reader.caller(&kernel), DOMAIN, &owner.receiving),
        Err(RuleError::Crypto(
            protocol_crypto::CryptoError::EnvelopeMismatch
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
        assert_eq!(
            kernel.key_envelope(&reader_publication, subject).unwrap(),
            envelope
        );
        let opened = open_key_envelope(
            &prepared.distribution().context(),
            &envelope.recipient,
            key,
            envelope,
        )
        .unwrap();
        assert_eq!(opened.expose_secret(), prepared.secret().expose_secret());
        let envelope = kernel.index_key_envelope(&publication, subject).unwrap();
        assert_eq!(
            kernel
                .index_key_envelope(&reader_publication, subject)
                .unwrap(),
            envelope
        );
        let opened = open_index_envelope(
            &prepared.distribution().index_context(),
            &envelope.recipient,
            key,
            envelope,
        )
        .unwrap();
        assert!(
            opened.verify_commitment(
                kernel
                    .authority(DOMAIN)
                    .unwrap()
                    .domain_index_binding()
                    .commitment
            )
        );
        assert_eq!(opened.expose_secret(), &[0x31; 32]);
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
fn historical_phase_sources_share_immutable_bindings_without_reviving_current_qualification() {
    let owner = Actor::new(1);
    let reader = Actor::new(20);
    let (mut kernel, manager) = setup(&[&owner, &reader]);
    let genesis = kernel.authority(DOMAIN).unwrap().current_control().unwrap();
    assert_eq!(
        kernel.historical_phase_secret_source(DOMAIN, genesis),
        Err(RuleError::WaitingKeys)
    );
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
    let rotation = rotate(&kernel, &owner, &manager, prepared.distribution().clone());
    let policy = kernel.observe_domain(DOMAIN, &rotation).unwrap();
    assert_eq!(
        kernel.historical_phase_secret_source(DOMAIN, policy),
        Err(RuleError::WaitingSeal)
    );
    kernel
        .finish_domain(
            DOMAIN,
            policy,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    let caller = owner.caller(&kernel);
    let handle = kernel.open_phase_secret_handle(&caller, DOMAIN).unwrap();
    let original = kernel.phase_secret_binding(&handle).unwrap().clone();
    assert_eq!(
        kernel.historical_phase_secret_source(DOMAIN, policy),
        Ok(&original)
    );
    let next_manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(70)).unwrap();
    let handoff = domain_record(
        &kernel,
        &owner,
        &owner,
        &manager,
        DomainChange::Handoff {
            manager: Appointment::new(1, owner.subject(), &next_manager).unwrap(),
            host: owner.reference(&kernel),
        },
        vec![],
        2,
    );
    let successor = apply_domain(&mut kernel, &handoff);
    let manager = next_manager;
    assert!(std::ptr::eq(
        kernel
            .historical_phase_secret_source(DOMAIN, policy)
            .unwrap(),
        kernel
            .historical_phase_secret_source(DOMAIN, successor)
            .unwrap(),
    ));
    let (extra_dev, _) = enroll(&mut kernel, &owner);
    // Additive enrollment does not stall existing devices; the newly enrolled
    // device lacks an envelope until granted or rotated.
    kernel
        .open_phase_secret_handle(&owner.caller(&kernel), DOMAIN)
        .unwrap();
    let extra_caller = kernel
        .authenticate(
            Subject {
                user: owner.user,
                device: extra_dev.device_id(),
            },
            &extra_dev,
        )
        .unwrap();
    assert!(matches!(
        kernel.open_phase_secret_handle(&extra_caller, DOMAIN),
        Err(RuleError::NotAuthorized)
    ));
    assert_eq!(
        kernel.historical_phase_secret_source(DOMAIN, policy),
        Ok(&original)
    );
    let removal = domain_record(
        &kernel,
        &owner,
        &owner,
        &manager,
        DomainChange::SetMember {
            user: reader.user,
            role: None,
        },
        vec![],
        3,
    );
    let removal = kernel.observe_domain(DOMAIN, &removal).unwrap();
    assert_eq!(
        kernel.historical_phase_secret_source(DOMAIN, removal),
        Err(RuleError::WaitingSeal)
    );
    kernel
        .finish_domain(
            DOMAIN,
            removal,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    assert_eq!(
        kernel.historical_phase_secret_source(DOMAIN, removal),
        Err(RuleError::WaitingKeys)
    );
    let next = prepare(&kernel, &owner, 40);
    let rotation = rotate(&kernel, &owner, &manager, next.distribution().clone());
    let next_policy = apply_domain(&mut kernel, &rotation);
    assert_ne!(
        kernel.historical_phase_secret_source(DOMAIN, next_policy),
        Ok(&original)
    );
    assert!(matches!(
        kernel.phase_secret_binding(&handle),
        Err(RuleError::StaleGeneration)
    ));
    kernel.lock().unwrap();
    assert_eq!(
        kernel.historical_phase_secret_source(DOMAIN, policy),
        Ok(&original)
    );
    assert!(matches!(
        kernel.open_phase_secret_handle(&caller, DOMAIN),
        Err(RuleError::Locked)
    ));
    let unknown = ObjectId::from_bytes([0xff; 32]);
    assert_eq!(
        kernel.historical_phase_secret_source(DOMAIN, DomainControlId::from_object_id(unknown)),
        Err(RuleError::MissingControl(unknown))
    );
    assert_eq!(
        kernel.historical_phase_secret_source(AccessDomainId::from_bytes([0xff; 32]), policy),
        Err(RuleError::NotAuthorized)
    );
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
    for mutation in 0..11 {
        let mut distribution = original.clone();
        let shard = inline_shard_mut(&mut distribution);
        match mutation {
            0 => {
                shard.envelopes.pop();
            }
            1 => shard.envelopes.push(shard.envelopes[0].clone()),
            2 => shard.envelopes.reverse(),
            3 => {
                shard.recipients.pop();
                shard.envelopes.pop();
            }
            4 => {
                shard.identities.clear();
            }
            5 => shard.recipients[0].public_key[0] ^= 1,
            6 => {
                shard
                    .identities
                    .insert(UserId::from_bytes([9; 32]), owner.genesis.id());
            }
            7 => {
                shard.index_envelopes.pop();
            }
            8 => shard.index_envelopes.push(shard.index_envelopes[0].clone()),
            9 => shard.index_envelopes.reverse(),
            _ => shard.index_envelopes[0].recipient.public_key[0] ^= 1,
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
    inline_shard_mut(distribution).envelopes[0].ciphertext[0] ^= 1;
    assert!(matches!(
        kernel.observe_domain(DOMAIN, &record),
        Err(RuleError::Crypto(
            protocol_crypto::CryptoError::InvalidSignature
        ))
    ));
    assert_eq!(kernel.authority(DOMAIN).unwrap().heads(), heads);
    let mut wrong_phase = original.clone();
    wrong_phase.phase += 1;
    let record = rotate(&kernel, &owner, &manager, wrong_phase);
    assert_eq!(
        kernel.observe_domain(DOMAIN, &record),
        Err(RuleError::WrongScope)
    );
    assert_eq!(kernel.authority(DOMAIN).unwrap().heads(), heads);

    // A correct signature and exact list are not proof of decryptable bytes.
    let mut corrupt = original.clone();
    let position = inline_shard(&corrupt)
        .envelopes
        .iter()
        .position(|envelope| envelope.recipient.device == owner.device.device_id())
        .unwrap();
    inline_shard_mut(&mut corrupt).envelopes[position].ciphertext[0] ^= 1;
    corrupt.shards_root = inline_shard(&corrupt).shard_leaf_id();
    let record = rotate(&kernel, &owner, &manager, corrupt.clone());
    apply_domain(&mut kernel, &record);
    assert!(matches!(
        kernel.open_current_phase_secret(&owner.caller(&kernel), DOMAIN, &owner.receiving),
        Err(RuleError::Crypto(
            protocol_crypto::CryptoError::AuthenticationFailed
        ))
    ));
    let publication = kernel
        .open_key_publication(&owner.caller(&kernel), DOMAIN)
        .unwrap();
    let published = kernel.key_envelope(&publication, owner.subject()).unwrap();
    assert_eq!(published, &inline_shard(&corrupt).envelopes[position]);
    assert_ne!(published, &inline_shard(original).envelopes[position]);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn retirement_at_each_control_boundary_stops_old_outputs_and_preserves_local_work() {
    let owner = Actor::new(1);
    for cut in 0..4 {
        let (mut kernel, manager) = setup(&[&owner]);
        let (extra, old_key) = enroll(&mut kernel, &owner);
        make_ready(&mut kernel, &owner, &manager, vec![]);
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
        kernel
            .finish_domain(
                DOMAIN,
                id,
                &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
            )
            .unwrap();
        if cut == 2 {
            retire(&mut kernel, &owner, extra.device_id());
        }
        let publication = kernel.open_key_publication(&caller, DOMAIN);
        if cut == 3 {
            let publication = publication.unwrap();
            kernel.key_envelope(&publication, owner.subject()).unwrap();
            kernel
                .index_key_envelope(&publication, owner.subject())
                .unwrap();
            retire(&mut kernel, &owner, extra.device_id());
            assert!(matches!(
                kernel.key_envelope(&publication, owner.subject()),
                Err(RuleError::StaleGeneration)
            ));
            assert!(matches!(
                kernel.index_key_envelope(&publication, owner.subject()),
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
        assert!(kernel.open_key_publication(&caller, DOMAIN).is_err());
        assert!(matches!(
            kernel.open_current_phase_secret(&caller, DOMAIN, &owner.receiving),
            Err(RuleError::StaleGeneration)
        ));
        let fresh = prepare(&kernel, &owner, 50);
        assert_eq!(fresh.distribution().recipient_count, 1);
        assert_ne!(
            prepared.secret().expose_secret(),
            fresh.secret().expose_secret()
        );
        let record = rotate(&kernel, &owner, &manager, fresh.distribution().clone());
        apply_domain(&mut kernel, &record);
        let publication = kernel.open_key_publication(&caller, DOMAIN).unwrap();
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
                &fresh.distribution().context(),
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
        .open_key_publication(&owner.caller(&kernel), DOMAIN)
        .unwrap();
    enroll(&mut kernel, &outsider);
    kernel.key_envelope(&publication, owner.subject()).unwrap();
    let (extra_dev, _extra_recv) = enroll(&mut kernel, &owner);
    // Held handles are invalidated by any member identity change...
    assert!(matches!(
        kernel.key_envelope(&publication, owner.subject()),
        Err(RuleError::StaleGeneration)
    ));
    // ...but strictly additive device enrollment does NOT stall existing devices
    // when reopening handles; only the newly enrolled device lacks an envelope.
    kernel
        .open_key_publication(&owner.caller(&kernel), DOMAIN)
        .unwrap();
    let extra_subject = Subject {
        user: owner.user,
        device: extra_dev.device_id(),
    };
    let extra_caller = kernel.authenticate(extra_subject, &extra_dev).unwrap();
    assert!(matches!(
        kernel.open_phase_secret_handle(&extra_caller, DOMAIN),
        Err(RuleError::NotAuthorized)
    ));
    let fresh = prepare(&kernel, &owner, 50);
    assert_eq!(fresh.distribution().recipient_count, 2);
    let record = rotate(&kernel, &owner, &manager, fresh.distribution().clone());
    apply_domain(&mut kernel, &record);
    kernel
        .open_key_publication(&owner.caller(&kernel), DOMAIN)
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
            &protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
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
        .open_key_publication(&owner.caller(&kernel), DOMAIN)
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
        kernel.finish_domain(DOMAIN, id, &seal_facts(&[&work])),
        Err(RuleError::MissingFact(work.id()))
    );
    assert!(matches!(
        kernel.prepare_key_distribution(
            &owner.caller(&kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([50; 32]),
            &protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
            &mut Entropy(50)
        ),
        Err(RuleError::WaitingSeal)
    ));
    kernel.retain_history_candidate(&work).unwrap();
    kernel
        .finish_domain(DOMAIN, id, &seal_facts(&[&work]))
        .unwrap();
    assert!(
        kernel
            .open_key_publication(&owner.caller(&kernel), DOMAIN)
            .is_err()
    );
    assert_eq!(
        prepare(&kernel, &owner, 50).distribution().recipient_count,
        1
    );
    assert_eq!(kernel.work(&owner_work, work.id()).unwrap(), &work);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn key_control_forks_recovery_and_lock_do_not_reactivate_old_publication() {
    let owner = Actor::new(1);
    let (mut kernel, manager) = setup(&[&owner]);
    let original_index = kernel
        .authority(DOMAIN)
        .unwrap()
        .domain_index_binding()
        .clone();
    let left = prepare(&kernel, &owner, 30);
    let right = prepare(&kernel, &owner, 40);
    let left_record = rotate(&kernel, &owner, &manager, left.distribution().clone());
    let right_record = rotate(&kernel, &owner, &manager, right.distribution().clone());
    let selected = apply_domain(&mut kernel, &left_record);
    let historical = kernel
        .historical_phase_secret_source(DOMAIN, selected)
        .unwrap()
        .clone();
    let publication = kernel
        .open_key_publication(&owner.caller(&kernel), DOMAIN)
        .unwrap();
    apply_domain(&mut kernel, &right_record);
    assert!(kernel.key_envelope(&publication, owner.subject()).is_err());
    assert!(matches!(
        kernel.open_key_publication(&owner.caller(&kernel), DOMAIN),
        Err(RuleError::ControlFork)
    ));
    assert_eq!(
        kernel.historical_phase_secret_source(DOMAIN, selected),
        Ok(&historical)
    );
    let manager =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(70)).unwrap();
    let recovery = recovery(&kernel, &owner, selected, &manager, 1);
    let recovered = kernel.recover_domain(&recovery).unwrap();
    assert_eq!(
        kernel.historical_phase_secret_source(DOMAIN, recovered),
        Err(RuleError::WaitingKeys)
    );
    assert_eq!(
        kernel.historical_phase_secret_source(DOMAIN, selected),
        Ok(&historical)
    );
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().domain_index_binding(),
        &original_index
    );
    assert!(matches!(
        kernel.open_key_publication(&owner.caller(&kernel), DOMAIN),
        Err(RuleError::WaitingKeys)
    ));
    let fresh = prepare(&kernel, &owner, 50);
    let record = rotate(&kernel, &owner, &manager, fresh.distribution().clone());
    apply_domain(&mut kernel, &record);
    let handle = kernel
        .open_domain_index_handle(&owner.caller(&kernel), DOMAIN)
        .unwrap();
    assert!(
        kernel
            .decrypt_domain_index_key(&handle, &owner.receiving)
            .unwrap()
            .verify_commitment(original_index.commitment)
    );
    let caller = owner.caller(&kernel);
    let publication = kernel.open_key_publication(&caller, DOMAIN).unwrap();
    kernel.lock().unwrap();
    assert!(matches!(
        kernel.key_envelope(&publication, owner.subject()),
        Err(RuleError::Locked)
    ));
    let fresh_caller = kernel.unlock(owner.subject(), &owner.device).unwrap();
    assert!(matches!(
        kernel.key_envelope(&publication, owner.subject()),
        Err(RuleError::StaleGeneration)
    ));
    assert!(matches!(
        kernel.open_key_publication(&caller, DOMAIN),
        Err(RuleError::StaleGeneration)
    ));
    let reopened = kernel.open_key_publication(&fresh_caller, DOMAIN).unwrap();
    assert_eq!(
        kernel.key_envelope(&reopened, owner.subject()).unwrap(),
        &inline_shard(fresh.distribution()).envelopes[0]
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn publication_selects_only_current_signed_bytes_and_never_reactivates_old_phase_handles() {
    let owner = Actor::new(1);
    let (mut kernel, manager) = setup(&[&owner]);
    let caller = owner.caller(&kernel);
    let initial = prepare(&kernel, &owner, 30);
    let record = rotate(&kernel, &owner, &manager, initial.distribution().clone());
    apply_domain(&mut kernel, &record);
    let original = kernel.open_key_publication(&caller, DOMAIN).unwrap();

    let next = prepare(&kernel, &owner, 40);
    let unsigned = prepare(&kernel, &owner, 50);
    let still_current = kernel.open_key_publication(&caller, DOMAIN).unwrap();
    assert_eq!(
        kernel
            .key_envelope(&still_current, owner.subject())
            .unwrap(),
        &inline_shard(initial.distribution()).envelopes[0]
    );
    let record = rotate(&kernel, &owner, &manager, next.distribution().clone());
    let id = kernel.observe_domain(DOMAIN, &record).unwrap();
    assert!(matches!(
        kernel.open_key_publication(&caller, DOMAIN),
        Err(RuleError::WaitingSeal)
    ));
    kernel
        .finish_domain(
            DOMAIN,
            id,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    let expected = next.distribution().clone();
    assert_ne!(expected, *unsigned.distribution());
    drop((initial, next, unsigned));

    for old in [original, still_current] {
        assert!(matches!(
            kernel.key_envelope(&old, owner.subject()),
            Err(RuleError::StaleGeneration)
        ));
        assert!(matches!(
            kernel.index_key_envelope(&old, owner.subject()),
            Err(RuleError::StaleGeneration)
        ));
    }
    let current = kernel.open_key_publication(&caller, DOMAIN).unwrap();
    assert_eq!(
        kernel.key_envelope(&current, owner.subject()).unwrap(),
        &inline_shard(&expected).envelopes[0]
    );
    assert_eq!(
        kernel
            .index_key_envelope(&current, owner.subject())
            .unwrap(),
        &inline_shard(&expected).index_envelopes[0]
    );
    assert!(matches!(
        kernel.open_key_publication(&caller, AccessDomainId::from_bytes([0xff; 32])),
        Err(RuleError::NotAuthorized)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn genesis_commitment_blocks_replacement_even_on_first_receipt_and_valid_hpke() {
    let owner = Actor::new(1);
    let reader = Actor::new(20);
    for mode in 0..3 {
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
        let initial = prepare(&kernel, &owner, 30);
        let initial_record = rotate(&kernel, &owner, &manager, initial.distribution().clone());
        apply_domain(&mut kernel, &initial_record);
        let prepared = prepare(&kernel, &owner, 40);
        let mut distribution = prepared.distribution().clone();
        let position = inline_shard(&distribution)
            .index_envelopes
            .iter()
            .position(|e| e.recipient.user == reader.user)
            .unwrap();
        let idx_ctx = distribution.index_context();
        match mode {
            0 => {
                let recipient = inline_shard(&distribution).recipients[position].clone();
                inline_shard_mut(&mut distribution).index_envelopes[position] = seal_index_envelope(
                    &idx_ctx,
                    &recipient,
                    &DomainIndexKey::from_bytes(DOMAIN, [0x32; 32]),
                    &mut Entropy(60),
                )
                .unwrap()
            }
            1 => {
                let env = inline_shard(&distribution).envelopes[position].clone();
                inline_shard_mut(&mut distribution).index_envelopes[position] = env;
            }
            _ => {
                inline_shard_mut(&mut distribution).index_envelopes[position] =
                    inline_shard(initial.distribution()).index_envelopes[position].clone()
            }
        }
        distribution.shards_root = inline_shard(&distribution).shard_leaf_id();
        // Exact recipients and signatures cannot publicly prove another
        // device's decryptability. Each recipient checks its own material.
        let record = rotate(&kernel, &owner, &manager, distribution);
        apply_domain(&mut kernel, &record);
        let handle = kernel
            .open_domain_index_handle(&reader.caller(&kernel), DOMAIN)
            .unwrap();
        let error = kernel.decrypt_domain_index_key(&handle, &reader.receiving);
        assert!(
            matches!(error, Err(RuleError::Crypto(error)) if error == if mode == 0 { protocol_crypto::CryptoError::IndexCommitmentMismatch } else { protocol_crypto::CryptoError::AuthenticationFailed })
        );
        let handle = kernel
            .open_domain_index_handle(&owner.caller(&kernel), DOMAIN)
            .unwrap();
        assert!(
            kernel
                .decrypt_domain_index_key(&handle, &owner.receiving)
                .unwrap()
                .verify_commitment(kernel.domain_index_binding(&handle).unwrap().commitment)
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn wrong_domain_or_replacement_index_is_rejected_before_generating_any_distribution_material() {
    let owner = Actor::new(1);
    let (kernel, _) = setup(&[&owner]);
    for key in [
        DomainIndexKey::from_bytes(DOMAIN, [0x32; 32]),
        DomainIndexKey::from_bytes(AccessDomainId::from_bytes([4; 32]), [0x31; 32]),
    ] {
        let mut entropy = Entropy(60);
        assert!(
            kernel
                .prepare_key_distribution(
                    &owner.caller(&kernel),
                    DOMAIN,
                    PROFILE,
                    IntentNonce::from_bytes([1; 32]),
                    &key,
                    &mut entropy
                )
                .is_err()
        );
        assert_eq!(entropy.0, 60);
    }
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
        assert_eq!(prepared.distribution().recipient_count, 2);
        assert!(
            !inline_shard(prepared.distribution())
                .recipients
                .iter()
                .any(|recipient| recipient.device == extra.device_id())
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn additive_enrollment_does_not_stall_existing_devices_and_grant_phase_access_onboards_in_o1() {
    use protocol_types::codec::WireValue;
    use replica_kernel::authority::Authority;

    let owner = Actor::new(1);
    let member = Actor::new(20);
    let outsider = Actor::new(40);
    let (mut kernel, manager) = setup(&[&owner, &member, &outsider]);
    let add_member = domain_record(
        &kernel,
        &owner,
        &owner,
        &manager,
        DomainChange::SetMember {
            user: member.user,
            role: Some(Role::Editor),
        },
        vec![],
        1,
    );
    apply_domain(&mut kernel, &add_member);

    let index_key = DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]);
    let prepared = prepare(&kernel, &owner, 30);
    let rotate_rec = rotate(&kernel, &owner, &manager, prepared.distribution().clone());
    apply_domain(&mut kernel, &rotate_rec);
    let phase_before = kernel.authority(DOMAIN).unwrap().current_phase().unwrap();

    // Open handles before enrollment.
    let owner_pub = kernel
        .open_key_publication(&owner.caller(&kernel), DOMAIN)
        .unwrap();
    let member_phase = kernel
        .open_phase_secret_handle(&member.caller(&kernel), DOMAIN)
        .unwrap();

    // Member enrolls a second device (strictly additive).
    let (member_dev2, member_recv2) = enroll(&mut kernel, &member);

    // Held handles are invalidated by ScopeDependencies::invalidate(member).
    assert!(matches!(
        kernel.key_envelope(&owner_pub, owner.subject()),
        Err(RuleError::StaleGeneration)
    ));
    assert!(matches!(
        kernel.phase_secret_binding(&member_phase),
        Err(RuleError::StaleGeneration)
    ));

    // Existing devices (owner + member dev1) do NOT stall when reopening handles.
    let reopened_pub = kernel
        .open_key_publication(&owner.caller(&kernel), DOMAIN)
        .unwrap();
    kernel.key_envelope(&reopened_pub, owner.subject()).unwrap();
    let owner_secret = kernel
        .open_current_phase_secret(&owner.caller(&kernel), DOMAIN, &owner.receiving)
        .unwrap();
    assert_eq!(
        owner_secret.expose_secret(),
        prepared.secret().expose_secret()
    );
    let member_secret = kernel
        .open_current_phase_secret(&member.caller(&kernel), DOMAIN, &member.receiving)
        .unwrap();
    assert_eq!(
        member_secret.expose_secret(),
        prepared.secret().expose_secret()
    );

    // Newly enrolled device gets NotAuthorized until GrantPhaseAccess settles.
    let dev2_subject = Subject {
        user: member.user,
        device: member_dev2.device_id(),
    };
    let dev2_caller = kernel.authenticate(dev2_subject, &member_dev2).unwrap();
    assert!(matches!(
        kernel.open_phase_secret_handle(&dev2_caller, DOMAIN),
        Err(RuleError::NotAuthorized)
    ));

    // Issue O(1) DomainChange::GrantPhaseAccess for member (without bumping phase).
    let grant = kernel
        .prepare_phase_access_grant(
            &owner.caller(&kernel),
            DOMAIN,
            member.user,
            IntentNonce::from_bytes([77; 32]),
            prepared.secret(),
            &index_key,
            &mut Entropy(78),
        )
        .unwrap();
    let grant_change = DomainChange::GrantPhaseAccess {
        grant: Box::new(grant.clone()),
    };
    // Verify canonical CBOR round-trip for DomainChange::GrantPhaseAccess (tag 8).
    let encoded_change = grant_change.to_canonical_bytes();
    assert_eq!(
        DomainChange::from_canonical_bytes(&encoded_change),
        Ok(grant_change.clone())
    );

    let grant_record = domain_record(&kernel, &owner, &owner, &manager, grant_change, vec![], 2);
    Authority::precheck_control(&grant_record, DOMAIN).unwrap();
    apply_domain(&mut kernel, &grant_record);

    // Phase number MUST NOT have bumped!
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().current_phase().unwrap(),
        phase_before
    );

    // Newly enrolled device now decrypts both PhaseSecret and DomainIndexKey in O(1).
    let dev2_secret = kernel
        .open_current_phase_secret(&dev2_caller, DOMAIN, &member_recv2)
        .unwrap();
    assert_eq!(
        dev2_secret.expose_secret(),
        prepared.secret().expose_secret()
    );
    let dev2_index_handle = kernel
        .open_domain_index_handle(&dev2_caller, DOMAIN)
        .unwrap();
    let dev2_index = kernel
        .decrypt_domain_index_key(&dev2_index_handle, &member_recv2)
        .unwrap();
    assert_eq!(dev2_index.expose_secret(), index_key.expose_secret());

    // Precheck & authority reject GrantPhaseAccess for non-member or mismatched binding.
    let outsider_grant = kernel
        .prepare_phase_access_grant(
            &owner.caller(&kernel),
            DOMAIN,
            outsider.user,
            IntentNonce::from_bytes([79; 32]),
            prepared.secret(),
            &index_key,
            &mut Entropy(80),
        )
        .unwrap();
    let outsider_rec = domain_record(
        &kernel,
        &owner,
        &owner,
        &manager,
        DomainChange::GrantPhaseAccess {
            grant: Box::new(outsider_grant),
        },
        vec![],
        3,
    );
    assert_eq!(
        kernel.observe_domain(DOMAIN, &outsider_rec),
        Err(RuleError::NotAuthorized)
    );

    let mut bad_binding = grant.clone();
    bad_binding.source_binding.context.phase += 1;
    let bad_binding_rec = domain_record(
        &kernel,
        &owner,
        &owner,
        &manager,
        DomainChange::GrantPhaseAccess {
            grant: Box::new(bad_binding),
        },
        vec![],
        4,
    );
    assert_eq!(
        Authority::precheck_control(&bad_binding_rec, DOMAIN),
        Err(RuleError::WrongScope)
    );
    assert_eq!(
        kernel.observe_domain(DOMAIN, &bad_binding_rec),
        Err(RuleError::WrongScope)
    );

    // CRITICAL SECURITY GUARANTEE: Retiring the newly granted device IMMEDIATELY
    // triggers fail-closed StaleGeneration for EVERY device (including owner!).
    retire(&mut kernel, &member, member_dev2.device_id());
    assert!(matches!(
        kernel.open_phase_secret_handle(&owner.caller(&kernel), DOMAIN),
        Err(RuleError::StaleGeneration)
    ));
    assert!(matches!(
        kernel.open_phase_secret_handle(&member.caller(&kernel), DOMAIN),
        Err(RuleError::StaleGeneration)
    ));
    assert!(matches!(
        kernel.open_key_publication(&owner.caller(&kernel), DOMAIN),
        Err(RuleError::StaleGeneration)
    ));

    // Rotating the secret clears StaleGeneration and excludes the retired device.
    let rotated = prepare(&kernel, &owner, 90);
    assert_eq!(rotated.distribution().recipient_count, 2);
    let rotate_rec2 = rotate(&kernel, &owner, &manager, rotated.distribution().clone());
    apply_domain(&mut kernel, &rotate_rec2);
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().current_phase().unwrap(),
        phase_before + 1
    );
    kernel
        .open_phase_secret_handle(&owner.caller(&kernel), DOMAIN)
        .unwrap();
    kernel
        .open_phase_secret_handle(&member.caller(&kernel), DOMAIN)
        .unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn pending_phase_access_grant_and_recovery_fail_closed_when_granted_device_retires() {
    // Part 1: Pending GrantPhaseAccess path.
    {
        let owner = Actor::new(1);
        let member = Actor::new(20);
        let (mut kernel, manager) = setup(&[&owner, &member]);
        let add_member = domain_record(
            &kernel,
            &owner,
            &owner,
            &manager,
            DomainChange::SetMember {
                user: member.user,
                role: Some(Role::Editor),
            },
            vec![],
            1,
        );
        apply_domain(&mut kernel, &add_member);

        let index_key = DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]);
        let prepared = prepare(&kernel, &owner, 30);
        let rotate_rec = rotate(&kernel, &owner, &manager, prepared.distribution().clone());
        apply_domain(&mut kernel, &rotate_rec);

        // Warm PhaseKeySource::verified_revision while Ready.
        kernel
            .open_phase_secret_handle(&owner.caller(&kernel), DOMAIN)
            .unwrap();

        // Enroll member's second device, prepare GrantPhaseAccess covering it,
        // and observe it in Kernel as pending (WaitingSeal).
        let (member_dev2, _) = enroll(&mut kernel, &member);
        let grant = kernel
            .prepare_phase_access_grant(
                &owner.caller(&kernel),
                DOMAIN,
                member.user,
                IntentNonce::from_bytes([77; 32]),
                prepared.secret(),
                &index_key,
                &mut Entropy(78),
            )
            .unwrap();
        let grant_record = domain_record(
            &kernel,
            &owner,
            &owner,
            &manager,
            DomainChange::GrantPhaseAccess {
                grant: Box::new(grant),
            },
            vec![],
            2,
        );
        let grant_id = kernel.observe_domain(DOMAIN, &grant_record).unwrap();

        assert!(matches!(
            kernel.open_phase_secret_handle(&owner.caller(&kernel), DOMAIN),
            Err(RuleError::WaitingSeal)
        ));
        kernel
            .phase_material_evidence(&owner.caller(&kernel), DOMAIN)
            .unwrap();

        // Retiring the granted device while GrantPhaseAccess is still pending must
        // fail closed immediately for phase_material_evidence and post-finish opens.
        retire(&mut kernel, &member, member_dev2.device_id());
        assert!(matches!(
            kernel.phase_material_evidence(&owner.caller(&kernel), DOMAIN),
            Err(RuleError::StaleGeneration)
        ));

        kernel
            .finish_domain(
                DOMAIN,
                grant_id,
                &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
            )
            .unwrap();
        assert!(matches!(
            kernel.open_phase_secret_handle(&owner.caller(&kernel), DOMAIN),
            Err(RuleError::StaleGeneration)
        ));
    }

    // Part 2: Same-scope_users fork + recover_domain cache-invalidation path.
    {
        let owner = Actor::new(2);
        let member = Actor::new(22);
        let (mut kernel, manager) = setup(&[&owner, &member]);
        let add_member = domain_record(
            &kernel,
            &owner,
            &owner,
            &manager,
            DomainChange::SetMember {
                user: member.user,
                role: Some(Role::Editor),
            },
            vec![],
            1,
        );
        apply_domain(&mut kernel, &add_member);

        let index_key = DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]);
        let prepared = prepare(&kernel, &owner, 31);
        let rotate_rec = rotate(&kernel, &owner, &manager, prepared.distribution().clone());
        let rotate_id = apply_domain(&mut kernel, &rotate_rec);

        let (member_dev2, _) = enroll(&mut kernel, &member);
        let grant = kernel
            .prepare_phase_access_grant(
                &owner.caller(&kernel),
                DOMAIN,
                member.user,
                IntentNonce::from_bytes([79; 32]),
                prepared.secret(),
                &index_key,
                &mut Entropy(80),
            )
            .unwrap();

        // Two conflicting child controls off rotate_rec with identical scope_users = {owner, member}.
        let revoke_rec = domain_record(
            &kernel,
            &owner,
            &owner,
            &manager,
            DomainChange::RevokeGrant {
                grant_id: InvitationId::from_bytes([0x88; 32]),
            },
            vec![],
            2,
        );
        let grant_rec = domain_record(
            &kernel,
            &owner,
            &owner,
            &manager,
            DomainChange::GrantPhaseAccess {
                grant: Box::new(grant),
            },
            vec![],
            3,
        );

        // Apply Branch A (without grant_rec) first, retire member_dev2, and warm verified_revision.
        apply_domain(&mut kernel, &revoke_rec);
        retire(&mut kernel, &member, member_dev2.device_id());
        kernel
            .open_phase_secret_handle(&owner.caller(&kernel), DOMAIN)
            .unwrap();

        // Observe and finish Branch B (grant_rec referencing retired member_dev2), then recover onto it.
        let grant_id = apply_domain(&mut kernel, &grant_rec);
        let replacement =
            ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(125))
                .unwrap();
        let restore = recovery(&kernel, &owner, grant_id, &replacement, 5);
        kernel.recover_domain(&restore).unwrap();

        // DomainRecovery closes the phase (`WaitingKeys`) and selects grant_rec in
        // selected_history, so historical phase_material_evidence_at fails closed
        // with StaleGeneration because grant_rec references retired member_dev2.
        assert!(matches!(
            kernel.open_phase_secret_handle(&owner.caller(&kernel), DOMAIN),
            Err(RuleError::WaitingKeys)
        ));
        assert!(matches!(
            kernel.phase_material_evidence_at(&owner.caller(&kernel), DOMAIN, rotate_id),
            Err(RuleError::StaleGeneration)
        ));
    }
}
