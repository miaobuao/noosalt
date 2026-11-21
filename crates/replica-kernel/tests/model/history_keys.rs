use protocol_crypto::{
    CryptoError, DeviceSigningKey, HpkeReceivingKey, ManagementSigningKey, PhaseSecret,
    open_history_key_envelope, open_key_envelope, seal_history_key_envelope,
};
use protocol_types::control::ControlScope;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainProposal, DomainRecovery, Role};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration};
use replica_kernel::keys::{HistoryKeyGrant, PhaseSecretBinding};
use replica_kernel::*;

use super::support::*;

#[path = "history_keys/output.rs"]
mod output;

fn set_member(
    kernel: &mut Kernel,
    owner: &Actor,
    manager: &ManagementSigningKey,
    user: UserId,
    role: Option<Role>,
    seal: Vec<FactId>,
    nonce: u8,
) {
    let record_seal = seal_index(kernel, DOMAIN, seal.clone());
    let record = domain_record(
        kernel,
        owner,
        owner,
        manager,
        DomainChange::SetMember { user, role },
        seal,
        nonce,
    );
    apply_sealed_domain(kernel, &record, &record_seal);
}

fn historical_setup(
    alice: &Actor,
    bob: &Actor,
) -> (
    Kernel,
    ManagementSigningKey,
    DomainControlId,
    PhaseSecret,
    PhaseSecretBinding,
) {
    let (mut kernel, manager) = setup_ready(&[alice, bob]);
    let policy = kernel.authority(DOMAIN).unwrap().current_control().unwrap();
    let source = kernel
        .historical_phase_secret_source(DOMAIN, policy)
        .unwrap()
        .clone();
    let secret = phase_secret(&kernel, alice);
    set_member(
        &mut kernel,
        alice,
        &manager,
        bob.user,
        Some(Role::Viewer),
        vec![],
        1,
    );
    make_ready(&mut kernel, alice, &manager, vec![]);
    (kernel, manager, policy, secret, source)
}

fn prepare(
    kernel: &Kernel,
    alice: &Actor,
    bob: &Actor,
    policy: DomainControlId,
    secret: &PhaseSecret,
) -> HistoryKeyGrant {
    let caller = alice.caller(kernel);
    let plan = kernel
        .plan_history_key_grant(
            &caller,
            DOMAIN,
            policy,
            &CanonicalSet::new(vec![bob.user]),
            IntentNonce::from_bytes([0x61; 32]),
        )
        .unwrap();
    kernel
        .prepare_history_key_grant(&caller, &plan, secret, &mut Entropy(0x62))
        .unwrap()
}

fn request(
    kernel: &Kernel,
    actor: &Actor,
    grant: HistoryKeyGrant,
) -> SignedRequest<DomainProposal> {
    let authority = kernel.authority(DOMAIN).unwrap();
    SignedRequest::sign(
        Request {
            scope: ControlScope::Domain(DOMAIN),
            predecessor: authority.current_control().unwrap(),
            term: authority.manager().unwrap().term,
            requester: actor.reference(kernel),
            nonce: grant.plan.recipients.nonce,
            action: DomainProposal {
                change: DomainChange::GrantHistory {
                    grant: Box::new(grant),
                },
                seal: protocol_types::seal::HistorySeal::empty(DOMAIN),
            },
        },
        &actor.device,
    )
    .unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn explicit_grant_keeps_current_phase_and_original_commitment_and_requires_completion() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager, policy, secret, source) = historical_setup(&alice, &bob);
    let caller = alice.caller(&kernel);
    let phase = kernel.authority(DOMAIN).unwrap().current_phase().unwrap();
    let grant = prepare(&kernel, &alice, &bob, policy, &secret);
    assert_eq!(grant.plan.source, source);
    assert_eq!(grant.plan.recipients.recipients.len(), 1);
    assert_eq!(grant.envelopes[0].recipient.user, bob.user);
    assert!(matches!(
        open_key_envelope(
            &source.context,
            &grant.envelopes[0].recipient,
            &bob.receiving,
            &grant.envelopes[0]
        ),
        Err(CryptoError::AuthenticationFailed)
    ));
    let record = kernel
        .sign_domain_control_candidate(&caller, request(&kernel, &alice, grant.clone()), &manager)
        .unwrap();
    let control = kernel.observe_domain(DOMAIN, &record).unwrap();
    assert!(matches!(
        kernel.open_history_key_publication(&caller, DOMAIN, control),
        Err(RuleError::WaitingSeal)
    ));
    kernel
        .finish_domain(
            DOMAIN,
            control,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().current_phase().unwrap(),
        phase
    );
    let publication = kernel
        .open_history_key_publication(&caller, DOMAIN, control)
        .unwrap();
    assert_eq!(
        kernel
            .history_key_envelope(&publication, bob.subject())
            .unwrap(),
        &grant.envelopes[0]
    );
    assert!(matches!(
        kernel.open_historical_phase_secret_handle(&caller, DOMAIN, control),
        Err(RuleError::NotAuthorized)
    ));
    let reader = bob.caller(&kernel);
    let handle = kernel
        .open_historical_phase_secret_handle(&reader, DOMAIN, control)
        .unwrap();
    assert_eq!(
        kernel.historical_phase_secret_binding(&handle).unwrap(),
        &source
    );
    assert!(
        kernel
            .decrypt_historical_phase_secret(&handle, &bob.receiving)
            .unwrap()
            .same_secret(&secret)
    );
    assert!(
        kernel
            .decrypt_historical_phase_secret(&handle, &alice.receiving)
            .is_err()
    );
    kernel.open_key_publication(&reader, DOMAIN).unwrap();

    // Current removal invalidates the old handle and forbids any new relay,
    // not just opening the recipient's own decryption capability.
    set_member(&mut kernel, &alice, &manager, bob.user, None, vec![], 2);
    assert!(matches!(
        kernel.history_key_envelope(&publication, bob.subject()),
        Err(RuleError::StaleGeneration)
    ));
    assert!(matches!(
        kernel.decrypt_historical_phase_secret(&handle, &bob.receiving),
        Err(RuleError::StaleGeneration)
    ));
    assert!(matches!(
        kernel.open_history_key_publication(&caller, DOMAIN, control),
        Err(RuleError::NotAuthorized)
    ));
    assert_eq!(
        kernel
            .historical_phase_secret_source(DOMAIN, policy)
            .unwrap(),
        &source
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn valid_aead_with_wrong_original_secret_or_wrong_exact_recipients_never_becomes_material() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager, policy, secret, _) = historical_setup(&alice, &bob);
    let grant = prepare(&kernel, &alice, &bob, policy, &secret);
    let caller = alice.caller(&kernel);
    let wrong = PhaseSecret::from_bytes([0x65; 32]);
    assert!(matches!(
        kernel.prepare_history_key_grant(&caller, &grant.plan, &wrong, &mut Entropy(0x66)),
        Err(RuleError::Crypto(CryptoError::SecretCommitmentMismatch))
    ));
    for mode in 0..4 {
        let mut changed = grant.clone();
        match mode {
            0 => changed.envelopes.clear(),
            1 => changed.envelopes.push(grant.envelopes[0].clone()),
            2 => changed.envelopes[0].recipient.public_key = alice.receiving.public_key(),
            _ => changed.plan.source.distribution = ObjectId::from_bytes([0x66; 32]),
        }
        let changed = request(&kernel, &alice, changed);
        assert!(
            kernel
                .sign_domain_control_candidate(&caller, changed, &manager)
                .is_err()
        );
    }
    let mut poisoned = grant;
    poisoned.envelopes[0] = seal_history_key_envelope(
        &poisoned.plan.context(),
        &poisoned.envelopes[0].recipient,
        &wrong,
        &mut Entropy(0x66),
    )
    .unwrap();
    assert!(
        open_history_key_envelope(
            &poisoned.plan.context(),
            &poisoned.envelopes[0].recipient,
            &bob.receiving,
            &poisoned.envelopes[0]
        )
        .unwrap()
        .same_secret(&wrong)
    );
    // Public signatures cannot prove another device's ciphertext decrypts to
    // the original key. Admission and receipt have deliberately separate gates.
    let record = kernel
        .sign_domain_control_candidate(&caller, request(&kernel, &alice, poisoned), &manager)
        .unwrap();
    let control = kernel.observe_domain(DOMAIN, &record).unwrap();
    kernel
        .finish_domain(
            DOMAIN,
            control,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    let handle = kernel
        .open_historical_phase_secret_handle(&bob.caller(&kernel), DOMAIN, control)
        .unwrap();
    assert!(matches!(
        kernel.decrypt_historical_phase_secret(&handle, &bob.receiving),
        Err(RuleError::Crypto(CryptoError::SecretCommitmentMismatch))
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn identity_cut_drift_blocks_new_grants_and_current_publication_not_original_historical_evidence() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager, policy, secret, _) = historical_setup(&alice, &bob);
    let caller = alice.caller(&kernel);
    let grant = prepare(&kernel, &alice, &bob, policy, &secret);
    let signed = request(&kernel, &alice, grant);
    let original = ControlRecord::sign(signed.clone(), alice.reference(&kernel), &manager).unwrap();
    let key = DeviceSigningKey::generate(&mut Entropy(0x66)).unwrap();
    let receiving = HpkeReceivingKey::generate(&mut Entropy(0x67)).unwrap();
    let changes = DeviceChanges {
        enroll: vec![
            DeviceRegistration::sign(
                bob.user,
                EndpointId::from_bytes([0x66; 32]),
                receiving.public_key(),
                &key,
            )
            .unwrap(),
        ],
        retire: CanonicalSet::new(vec![]),
        next_manager: None,
    };
    let control = user_record(&bob, bob.reference(&kernel).control, changes, 3);
    kernel.observe_user(&control).unwrap();
    assert!(matches!(
        kernel.sign_domain_control_candidate(&caller, signed, &manager),
        Err(RuleError::StaleGeneration)
    ));
    let control = kernel.observe_domain(DOMAIN, &original).unwrap();
    kernel
        .finish_domain(
            DOMAIN,
            control,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    // Additive enrollment blocks signing stale candidates, but does not stall
    // publication of an already-accepted grant; only the new device lacks access.
    kernel
        .open_history_key_publication(&caller, DOMAIN, control)
        .unwrap();
    let new_bob = kernel
        .authenticate(
            Subject {
                user: bob.user,
                device: protocol_crypto::DeviceSigner::device_id(&key),
            },
            &key,
        )
        .unwrap();
    assert!(matches!(
        kernel.open_historical_phase_secret_handle(&new_bob, DOMAIN, control),
        Err(RuleError::NotAuthorized)
    ));
    let fresh = prepare(&kernel, &alice, &bob, policy, &secret);
    assert_eq!(fresh.envelopes.len(), 2);
    let record = kernel
        .sign_domain_control_candidate(&caller, request(&kernel, &alice, fresh), &manager)
        .unwrap();
    let control = kernel.observe_domain(DOMAIN, &record).unwrap();
    kernel
        .finish_domain(
            DOMAIN,
            control,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    kernel
        .open_history_key_publication(&caller, DOMAIN, control)
        .unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_selected_state_not_all_causal_parents_defines_shareable_history() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager) = setup(&[&alice, &bob]);
    set_member(
        &mut kernel,
        &alice,
        &manager,
        bob.user,
        Some(Role::Viewer),
        vec![],
        1,
    );
    let left = kernel
        .prepare_key_distribution(
            &alice.caller(&kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([2; 32]),
            &protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
            &mut Entropy(0x70),
        )
        .unwrap();
    let right = kernel
        .prepare_key_distribution(
            &alice.caller(&kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([3; 32]),
            &protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
            &mut Entropy(0x80),
        )
        .unwrap();
    let left = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::RotateSecret {
            distribution: Box::new(left.distribution().clone()),
        },
        vec![],
        2,
    );
    let right = domain_record(
        &kernel,
        &alice,
        &alice,
        &manager,
        DomainChange::RotateSecret {
            distribution: Box::new(right.distribution().clone()),
        },
        vec![],
        3,
    );
    let left_id = kernel.observe_domain(DOMAIN, &left).unwrap();
    kernel
        .finish_domain(
            DOMAIN,
            left_id,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    let right_id = kernel.observe_domain(DOMAIN, &right).unwrap();
    kernel
        .finish_domain(
            DOMAIN,
            right_id,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    let next =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x90)).unwrap();
    let recovery = DomainRecovery::sign(
        DomainRecovery {
            domain: DOMAIN,
            owner: alice.user,
            parents: CanonicalSet::new(vec![left_id, right_id]),
            selected: left_id,
            manager: Appointment::new(1, alice.subject(), &next).unwrap(),
            host: alice.reference(&kernel),
            nonce: IntentNonce::from_bytes([4; 32]),
            signature: Ed25519Signature::from_bytes([0; 64]),
        },
        &alice.root,
    )
    .unwrap();
    kernel.recover_domain(&recovery).unwrap();
    kernel
        .historical_phase_secret_source(DOMAIN, right_id)
        .unwrap();
    let caller = alice.caller(&kernel);
    let targets = CanonicalSet::new(vec![bob.user]);
    kernel
        .plan_history_key_grant(
            &caller,
            DOMAIN,
            left_id,
            &targets,
            IntentNonce::from_bytes([5; 32]),
        )
        .unwrap();
    assert!(matches!(
        kernel.plan_history_key_grant(
            &caller,
            DOMAIN,
            right_id,
            &targets,
            IntentNonce::from_bytes([5; 32])
        ),
        Err(RuleError::WrongScope)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn recovery_does_not_merge_completed_grants_from_the_unselected_branch() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager, policy, secret, _) = historical_setup(&alice, &bob);
    let left = prepare(&kernel, &alice, &bob, policy, &secret);
    let mut right_plan = left.plan.clone();
    right_plan.recipients.nonce = IntentNonce::from_bytes([0x70; 32]);
    let caller = alice.caller(&kernel);
    let right = kernel
        .prepare_history_key_grant(&caller, &right_plan, &secret, &mut Entropy(0x71))
        .unwrap();
    let left = kernel
        .sign_domain_control_candidate(&caller, request(&kernel, &alice, left), &manager)
        .unwrap();
    let right = kernel
        .sign_domain_control_candidate(&caller, request(&kernel, &alice, right), &manager)
        .unwrap();
    let left_id = kernel.observe_domain(DOMAIN, &left).unwrap();
    kernel
        .finish_domain(
            DOMAIN,
            left_id,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    let old = kernel
        .open_history_key_publication(&caller, DOMAIN, left_id)
        .unwrap();
    let right_id = kernel.observe_domain(DOMAIN, &right).unwrap();
    kernel
        .finish_domain(
            DOMAIN,
            right_id,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        )
        .unwrap();
    assert!(kernel.history_key_envelope(&old, bob.subject()).is_err());
    assert!(matches!(
        kernel.open_history_key_publication(&caller, DOMAIN, left_id),
        Err(RuleError::ControlFork)
    ));
    let next =
        ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0x90)).unwrap();
    let recovery = DomainRecovery::sign(
        DomainRecovery {
            domain: DOMAIN,
            owner: alice.user,
            parents: CanonicalSet::new(vec![left_id, right_id]),
            selected: right_id,
            manager: Appointment::new(1, alice.subject(), &next).unwrap(),
            host: alice.reference(&kernel),
            nonce: IntentNonce::from_bytes([0x72; 32]),
            signature: Ed25519Signature::from_bytes([0; 64]),
        },
        &alice.root,
    )
    .unwrap();
    kernel.recover_domain(&recovery).unwrap();
    assert!(matches!(
        kernel.open_history_key_publication(&caller, DOMAIN, left_id),
        Err(RuleError::NotAuthorized)
    ));
    kernel
        .open_history_key_publication(&caller, DOMAIN, right_id)
        .unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn manager_history_grants_use_the_same_target_role_bounds_as_member_management() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut kernel, manager, policy, secret, _) = historical_setup(&alice, &bob);
    // The current phase is deliberately not eligible as an old source.
    let current_policy = kernel.authority(DOMAIN).unwrap().current_control().unwrap();
    assert!(matches!(
        kernel.plan_history_key_grant(
            &alice.caller(&kernel),
            DOMAIN,
            current_policy,
            &CanonicalSet::new(vec![bob.user]),
            IntentNonce::from_bytes([5; 32])
        ),
        Err(RuleError::WrongScope)
    ));
    let charlie = Actor::new(50);
    kernel.add_identity(charlie.identity()).unwrap();
    for viewers in [true, false] {
        set_member(
            &mut kernel,
            &alice,
            &manager,
            charlie.user,
            Some(Role::Manager {
                editors: false,
                viewers,
            }),
            vec![],
            6,
        );
        let owner = alice.caller(&kernel);
        let plan = kernel
            .plan_history_key_grant(
                &owner,
                DOMAIN,
                policy,
                &CanonicalSet::new(vec![bob.user]),
                IntentNonce::from_bytes([7; 32]),
            )
            .unwrap();
        let grant = kernel
            .prepare_history_key_grant(&owner, &plan, &secret, &mut Entropy(0x69))
            .unwrap();
        let signed = request(&kernel, &charlie, grant);
        let result = kernel.sign_domain_control_candidate(&owner, signed, &manager);
        assert_eq!(result.is_ok(), viewers);
        if !viewers {
            assert!(matches!(result, Err(RuleError::NotAuthorized)));
        }
    }
    for role in [
        Role::Manager {
            editors: true,
            viewers: true,
        },
        Role::Viewer,
    ] {
        set_member(
            &mut kernel,
            &alice,
            &manager,
            bob.user,
            Some(role),
            vec![],
            4,
        );
        assert!(matches!(
            kernel.plan_history_key_grant(
                &bob.caller(&kernel),
                DOMAIN,
                policy,
                &CanonicalSet::new(vec![alice.user]),
                IntentNonce::from_bytes([5; 32])
            ),
            Err(RuleError::NotAuthorized)
        ));
        let owner = alice.caller(&kernel);
        let plan = kernel
            .plan_history_key_grant(
                &owner,
                DOMAIN,
                policy,
                &CanonicalSet::new(vec![alice.user]),
                IntentNonce::from_bytes([5; 32]),
            )
            .unwrap();
        // A valid current management host cannot authorize a requester's
        // escalation beyond that requester's own role bounds.
        let grant = kernel
            .prepare_history_key_grant(&owner, &plan, &secret, &mut Entropy(0x68))
            .unwrap();
        let signed = request(&kernel, &bob, grant);
        assert!(matches!(
            kernel.sign_domain_control_candidate(&owner, signed, &manager),
            Err(RuleError::NotAuthorized)
        ));
    }
    let caller = alice.caller(&kernel);
    assert!(matches!(
        kernel.plan_history_key_grant(
            &caller,
            DOMAIN,
            policy,
            &CanonicalSet::new(vec![]),
            IntentNonce::from_bytes([5; 32])
        ),
        Err(RuleError::InvalidChange)
    ));
    let current = kernel.authority(DOMAIN).unwrap().current_control().unwrap();
    // The current policy here has no new distribution; it is not an old source.
    assert!(
        kernel
            .plan_history_key_grant(
                &caller,
                DOMAIN,
                current,
                &CanonicalSet::new(vec![bob.user]),
                IntentNonce::from_bytes([5; 32])
            )
            .is_err()
    );
}
