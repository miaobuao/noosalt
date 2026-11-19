use std::cell::Cell;
use std::rc::Rc;

use peer_workflows::{IntentError, ResourceSession};
use protocol_crypto::{
    CryptoError, EntropySource, EntropyUnavailable, PhaseSecret, seal_history_key_envelope,
};
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::local::LocalRecordPurpose;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainProposal, Role};
use replica_kernel::files::SignedResourceFact;
use replica_kernel::keys::{HistoryKeyGrant, PhaseSecretBinding};
use replica_kernel::repository::{
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use replica_kernel::{ControlRecord, ControlTransition, Request, RuleError, SignedRequest};

mod support;
use support::*;

#[path = "support/cases.rs"]
mod cases;

#[path = "history_keys/pending.rs"]
mod pending;

#[path = "history_keys/work.rs"]
mod work;

#[cfg(target_os = "linux")]
#[path = "history_keys/durable.rs"]
mod durable;

struct FailAfter(usize, Entropy);

impl EntropySource for FailAfter {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        if self.0 == 0 {
            return Err(EntropyUnavailable);
        }
        self.0 -= 1;
        self.1.fill_256_bits(output)
    }
}

struct CountRepository {
    inner: TestRepository,
    reads: Rc<Cell<usize>>,
}

impl Repository for CountRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }
    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.reads.set(self.reads.get() + 1);
        self.inner.read(key)
    }
    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        self.inner.commit(transaction)
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn domain_completion_rejects_substituted_index_before_missing_facts_or_repository_io() {
    let alice = Actor::new(10);
    let repository = TestRepository::default();
    let reads = Rc::new(Cell::new(0));
    let (mut session, manager) = setup_repository(
        CountRepository {
            inner: repository.clone(),
            reads: reads.clone(),
        },
        &[&alice],
        0xf0,
    );
    let missing = FactId::from_object_id(ObjectId::from_bytes([0x91; 32]));
    let evidence = seal_index(session.kernel().unwrap(), vec![missing]);
    let record = domain_record(
        session.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::Seal,
        vec![missing],
        1,
    );
    let control = DomainControlId::from_object_id(record.object_id());
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut Entropy(0x70),
        )
        .unwrap();
    let before_reads = reads.get();
    let before_records = repository.records.borrow().clone();
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    for substituted in [
        protocol_types::seal::HistorySealIndex::empty(DOMAIN),
        protocol_types::seal::HistorySealIndex::new(
            AccessDomainId::from_bytes([0x92; 32]),
            evidence.claims().clone(),
        )
        .unwrap(),
        protocol_types::seal::HistorySealIndex::new(
            DOMAIN,
            [(
                ResourceId::from_bytes([0x93; 32]),
                CanonicalSet::new(vec![missing]),
            )]
            .into_iter()
            .collect(),
        )
        .unwrap(),
    ] {
        assert_eq!(
            session.finish_domain(
                DOMAIN,
                control,
                &substituted,
                &mut FailAfter(0, Entropy(0x71)),
            ),
            Err(IntentError::Rule(RuleError::NonClosedSeal))
        );
    }
    assert_eq!(
        session.finish_domain(DOMAIN, control, &evidence, &mut FailAfter(0, Entropy(0x71)),),
        Err(IntentError::Rule(RuleError::MissingFact(missing)))
    );
    assert_eq!(reads.get(), before_reads);
    assert_eq!(*repository.records.borrow(), before_records);
    assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
}

struct Fixture {
    transitions: Vec<ControlTransition>,
    policy: DomainControlId,
    source: PhaseSecretBinding,
    secret: PhaseSecret,
    candidate: SignedResourceFact,
    grant: DomainControlId,
    grant_record: ControlRecord<DomainProposal>,
}

fn rotate(
    session: &mut ResourceSession<impl Repository>,
    alice: &Actor,
    manager: &protocol_crypto::ManagementSigningKey,
    seed: u8,
) -> ControlRecord<DomainProposal> {
    let kernel = session.kernel().unwrap();
    let prepared = kernel
        .prepare_key_distribution(
            &alice.caller(kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([seed; 32]),
            &protocol_crypto::DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
            &mut Entropy(seed),
        )
        .unwrap();
    let record = domain_record(
        kernel,
        alice,
        manager,
        DomainChange::RotateSecret {
            distribution: Box::new(prepared.distribution().clone()),
        },
        vec![],
        seed,
    );
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record.clone())),
            &mut Entropy(seed),
        )
        .unwrap();
    session
        .finish_domain(
            DOMAIN,
            DomainControlId::from_object_id(record.object_id()),
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
            &mut Entropy(seed + 1),
        )
        .unwrap();
    record
}

fn grant_request(
    session: &ResourceSession<impl Repository>,
    alice: &Actor,
    grant: HistoryKeyGrant,
) -> SignedRequest<DomainProposal> {
    let authority = session.kernel().unwrap().authority(DOMAIN).unwrap();
    SignedRequest::sign(
        Request {
            scope: ControlScope::Domain(DOMAIN),
            predecessor: authority.current_control().unwrap(),
            term: authority.manager().unwrap().term,
            requester: alice.reference(session.kernel().unwrap()),
            nonce: grant.plan.recipients.nonce,
            action: DomainProposal {
                change: DomainChange::GrantHistory {
                    grant: Box::new(grant),
                },
                seal: protocol_types::seal::HistorySeal::empty(DOMAIN),
            },
        },
        &alice.device,
    )
    .unwrap()
}

fn fixture(alice: &Actor, bob: &Actor) -> Fixture {
    fixture_with_seal(alice, bob, false)
}

fn fixture_with_seal(alice: &Actor, bob: &Actor, sealed: bool) -> Fixture {
    fixture_with_owner(alice, bob, sealed).0
}

fn fixture_with_owner(
    alice: &Actor,
    bob: &Actor,
    sealed: bool,
) -> (Fixture, ResourceSession<TestRepository>) {
    let (mut owner, manager) = setup(&[alice, bob]);
    let first = rotate(&mut owner, alice, &manager, 0x60);
    let policy = DomainControlId::from_object_id(first.object_id());
    let caller = alice.caller(owner.kernel().unwrap());
    let source = owner
        .kernel()
        .unwrap()
        .historical_phase_secret_source(DOMAIN, policy)
        .unwrap()
        .clone();
    let secret = phase_secret(owner.kernel().unwrap(), alice);
    // Keep ordinary cases unconfirmed; bootstrap cases put this in the member
    // seal to exercise the missing-historical-material cycle.
    let candidate = file(owner.kernel().unwrap(), alice, vec![], 0x53)
        .original()
        .clone();
    owner
        .cache_current_phase_secret(&caller, DOMAIN, &alice.receiving, &mut Entropy(0x63))
        .unwrap();
    if sealed {
        owner
            .retain_history_candidate(&candidate, &mut Entropy(0x62))
            .unwrap();
    }
    let member_seal = seal_index(
        owner.kernel().unwrap(),
        if sealed { vec![candidate.id()] } else { vec![] },
    );
    let member = domain_record(
        owner.kernel().unwrap(),
        alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Viewer),
        },
        if sealed { vec![candidate.id()] } else { vec![] },
        1,
    );
    owner
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(member.clone())),
            &mut Entropy(0x64),
        )
        .unwrap();
    owner
        .finish_domain(
            DOMAIN,
            DomainControlId::from_object_id(member.object_id()),
            &member_seal,
            &mut Entropy(0x65),
        )
        .unwrap();
    let current = rotate(&mut owner, alice, &manager, 0x70);
    let plan = owner
        .kernel()
        .unwrap()
        .plan_history_key_grant(
            &caller,
            DOMAIN,
            policy,
            &CanonicalSet::new(vec![bob.subject.user]),
            IntentNonce::from_bytes([0x71; 32]),
        )
        .unwrap();
    let prepared = owner
        .prepare_history_key_grant_with_stored_secret(&caller, &plan, &mut Entropy(0x72))
        .unwrap();
    let request = grant_request(&owner, alice, prepared);
    let record = owner
        .issue_domain_control(&caller, request, &manager, &mut Entropy(0x73))
        .unwrap();
    let grant = DomainControlId::from_object_id(record.object_id());
    owner
        .finish_domain(
            DOMAIN,
            grant,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x74),
        )
        .unwrap();
    let mut transitions = Vec::new();
    for record in [first, member, current, record.clone()] {
        let control = DomainControlId::from_object_id(record.object_id());
        let facts = if record.request.body.action.seal.is_empty(DOMAIN) {
            vec![]
        } else {
            vec![candidate.clone()]
        };
        transitions.push(ControlTransition::ObserveDomain(Box::new(record)));
        transitions.push(ControlTransition::FinishDomain {
            domain: DOMAIN,
            control,
            facts,
        });
    }
    (
        Fixture {
            transitions,
            policy,
            source,
            secret,
            candidate,
            grant,
            grant_record: record,
        },
        owner,
    )
}

fn recipient<R: Repository>(
    repository: R,
    alice: &Actor,
    bob: &Actor,
    fixture: &Fixture,
) -> ResourceSession<R> {
    let (mut session, _) = setup_repository(repository, &[alice, bob], 0xf0);
    for transition in &fixture.transitions {
        session
            .apply_control(transition.clone(), &mut Entropy(0x80))
            .unwrap();
    }
    session
}

fn material_key(source: &PhaseSecretBinding) -> LocalRecordId {
    store_key().record_id(
        STORE,
        LocalRecordPurpose::DomainPhaseSecret,
        &source.to_canonical_bytes(),
    )
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn explicit_recipient_receives_only_original_history_material_and_cold_replays_later_old_work() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob);
    let repository = TestRepository::default();
    let mut session = recipient(repository.clone(), &alice, &bob, &fixture);
    let caller = bob.caller(session.kernel().unwrap());
    assert!(matches!(
        session.retain_history_candidate(&fixture.candidate, &mut Entropy(0x81)),
        Err(IntentError::UnknownPhaseSecret)
    ));
    let handle = session
        .kernel()
        .unwrap()
        .open_historical_phase_secret_handle(&caller, DOMAIN, fixture.grant)
        .unwrap();
    assert!(matches!(
        session.load_historical_phase_secret(&caller, &handle),
        Err(IntentError::UnknownPhaseSecret)
    ));
    // Even if another principal's valid old material is cached, an explicitly
    // unlisted device cannot get a history handle or cache it via this grant.
    let unlisted = alice.caller(session.kernel().unwrap());
    assert!(matches!(
        session.cache_historical_phase_secret(
            &unlisted,
            DOMAIN,
            fixture.grant,
            &alice.receiving,
            &mut FailAfter(0, Entropy(0x81))
        ),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    ));
    session
        .cache_local_private_key(&caller, &bob.receiving, &mut Entropy(0x81))
        .unwrap();
    let status = session
        .cache_historical_phase_secret_with_stored_key(
            &caller,
            DOMAIN,
            fixture.grant,
            &mut Entropy(0x82),
        )
        .unwrap();
    assert_eq!(status.binding, fixture.source);
    assert!(
        session
            .load_historical_phase_secret(&caller, &handle)
            .unwrap()
            .same_secret(&fixture.secret)
    );
    assert!(matches!(
        session.open_crypto_ready(&caller, DOMAIN),
        Err(IntentError::UnknownPhaseSecret)
    ));
    let before = repository.records.borrow().clone();
    assert_eq!(
        session.cache_historical_phase_secret(
            &caller,
            DOMAIN,
            fixture.grant,
            &bob.receiving,
            &mut FailAfter(0, Entropy(0x83))
        ),
        Ok(status.clone())
    );
    assert_eq!(*repository.records.borrow(), before);
    session
        .retain_history_candidate(&fixture.candidate, &mut Entropy(0x84))
        .unwrap();
    assert!(
        !session
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .is_confirmed(fixture.candidate.id())
    );
    let session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x90),
    )
    .unwrap();
    let caller = bob.caller(session.kernel().unwrap());
    assert!(matches!(
        session.load_historical_phase_secret(&caller, &handle),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    ));
    let handle = session
        .kernel()
        .unwrap()
        .open_historical_phase_secret_handle(&caller, DOMAIN, fixture.grant)
        .unwrap();
    assert!(
        session
            .load_historical_phase_secret(&caller, &handle)
            .unwrap()
            .same_secret(&fixture.secret)
    );
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 1);
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .historical_phase_secret_source(DOMAIN, fixture.policy)
            .unwrap(),
        &fixture.source
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn history_receipt_recovers_original_material_through_every_entropy_and_commit_failure() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob);
    for mode in 0..5 {
        let fault = Rc::new(Cell::new(None));
        let repository = TestRepository::default();
        let mut session = recipient(
            FaultRepository {
                inner: repository.clone(),
                fault: fault.clone(),
            },
            &alice,
            &bob,
            &fixture,
        );
        let caller = bob.caller(session.kernel().unwrap());
        let before = repository.records.borrow().clone();
        let failed = if mode < 3 {
            session.cache_historical_phase_secret(
                &caller,
                DOMAIN,
                fixture.grant,
                &bob.receiving,
                &mut FailAfter(mode, Entropy(0x82)),
            )
        } else {
            fault.set(Some(if mode == 3 {
                Fault::BeforeCommit
            } else {
                Fault::AfterCommit
            }));
            session.cache_historical_phase_secret(
                &caller,
                DOMAIN,
                fixture.grant,
                &bob.receiving,
                &mut Entropy(0x82),
            )
        };
        assert!(failed.is_err());
        if mode == 0 {
            assert_eq!(*repository.records.borrow(), before);
            session.kernel().unwrap();
        } else {
            assert!(matches!(
                session.kernel(),
                Err(IntentError::RecoveryRequired)
            ));
            session.recover(&mut Entropy(0x90)).unwrap();
        }
        let caller = bob.caller(session.kernel().unwrap());
        let status = session
            .cache_historical_phase_secret(
                &caller,
                DOMAIN,
                fixture.grant,
                &bob.receiving,
                &mut Entropy(0x82),
            )
            .unwrap();
        assert_eq!(status.binding, fixture.source);
        session
            .retain_history_candidate(&fixture.candidate, &mut Entropy(0x85))
            .unwrap();
        ResourceSession::open(
            session.into_repository(),
            STORE,
            store_key(),
            &mut Entropy(0x91),
        )
        .unwrap();
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn source_queries_and_decodable_records_do_not_replace_confirmed_effects_or_recipient_authority() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob);
    for corruption in [false, true] {
        let repository = TestRepository::default();
        let reads = Rc::new(Cell::new(0));
        let mut session = recipient(
            CountRepository {
                inner: repository.clone(),
                reads: reads.clone(),
            },
            &alice,
            &bob,
            &fixture,
        );
        let caller = bob.caller(session.kernel().unwrap());
        session
            .cache_historical_phase_secret(
                &caller,
                DOMAIN,
                fixture.grant,
                &bob.receiving,
                &mut Entropy(0x82),
            )
            .unwrap();
        let handle = session
            .kernel()
            .unwrap()
            .open_historical_phase_secret_handle(&caller, DOMAIN, fixture.grant)
            .unwrap();
        let key = material_key(&fixture.source);
        let original = repository.records.borrow()[&key].clone();
        if corruption {
            repository
                .records
                .borrow_mut()
                .get_mut(&key)
                .unwrap()
                .value
                .ciphertext[0] ^= 1;
        } else {
            repository.records.borrow_mut().remove(&key);
        }
        assert!(
            session
                .load_historical_phase_secret(&caller, &handle)
                .is_err()
        );
        repository.records.borrow_mut().insert(key, original);
        assert!(matches!(
            session.load_historical_phase_secret(&caller, &handle),
            Err(IntentError::RecoveryRequired)
        ));
        session.recover(&mut Entropy(0x90)).unwrap();
        let caller = bob.caller(session.kernel().unwrap());
        let fresh = session
            .kernel()
            .unwrap()
            .open_historical_phase_secret_handle(&caller, DOMAIN, fixture.grant)
            .unwrap();
        assert!(
            session
                .load_historical_phase_secret(&caller, &fresh)
                .unwrap()
                .same_secret(&fixture.secret)
        );
        let before = reads.get();
        session.lock().unwrap();
        assert!(matches!(
            session.load_historical_phase_secret(&caller, &fresh),
            Err(IntentError::Rule(RuleError::Locked))
        ));
        assert_eq!(reads.get(), before);
    }
    // Cold replay must confirm this exact historical receipt's material effect
    // before attempting the next old-fact observation that needs the secret.
    for corrupt in [false, true] {
        let repository = TestRepository::default();
        let mut session = recipient(repository.clone(), &alice, &bob, &fixture);
        let caller = bob.caller(session.kernel().unwrap());
        session
            .cache_historical_phase_secret(
                &caller,
                DOMAIN,
                fixture.grant,
                &bob.receiving,
                &mut Entropy(0x82),
            )
            .unwrap();
        session
            .retain_history_candidate(&fixture.candidate, &mut Entropy(0x83))
            .unwrap();
        drop(session.into_repository());
        let key = material_key(&fixture.source);
        if corrupt {
            repository
                .records
                .borrow_mut()
                .get_mut(&key)
                .unwrap()
                .value
                .ciphertext[0] ^= 1;
        } else {
            repository.records.borrow_mut().remove(&key);
        }
        assert!(matches!(
            ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0x90)),
            Err(IntentError::InvalidSessionState)
        ));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn signed_poisoned_envelopes_do_not_bypass_original_commitment_even_on_cached_retry() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob);
    let repository = TestRepository::default();
    let mut session = recipient(repository.clone(), &alice, &bob, &fixture);
    let caller = bob.caller(session.kernel().unwrap());
    session
        .cache_historical_phase_secret(
            &caller,
            DOMAIN,
            fixture.grant,
            &bob.receiving,
            &mut Entropy(0x82),
        )
        .unwrap();
    let DomainChange::GrantHistory { grant } = &fixture.grant_record.request.body.action.change
    else {
        unreachable!()
    };
    let mut poisoned = *grant.clone();
    poisoned.plan.recipients.base = session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();
    poisoned.plan.recipients.nonce = IntentNonce::from_bytes([0x74; 32]);
    let wrong = PhaseSecret::from_bytes([0x75; 32]);
    poisoned.envelopes[0] = seal_history_key_envelope(
        &poisoned.plan.context(),
        &poisoned.envelopes[0].recipient,
        &wrong,
        &mut Entropy(0x76),
    )
    .unwrap();
    let signer = protocol_crypto::ManagementSigningKey::generate(
        ControlScope::Domain(DOMAIN),
        &mut Entropy(0xe0),
    )
    .unwrap();
    let request = grant_request(&session, &alice, poisoned);
    let owner = alice.caller(session.kernel().unwrap());
    let record = session
        .issue_domain_control(&owner, request, &signer, &mut Entropy(0x77))
        .unwrap();
    let control = DomainControlId::from_object_id(record.object_id());
    session
        .finish_domain(
            DOMAIN,
            control,
            &protocol_types::seal::HistorySealIndex::empty(DOMAIN),
            &mut Entropy(0x78),
        )
        .unwrap();
    let records = repository.records.borrow().clone();
    assert!(matches!(
        session.cache_historical_phase_secret(
            &caller,
            DOMAIN,
            control,
            &bob.receiving,
            &mut FailAfter(0, Entropy(0x79))
        ),
        Err(IntentError::Rule(RuleError::Crypto(
            CryptoError::SecretCommitmentMismatch
        )))
    ));
    assert_eq!(*repository.records.borrow(), records);
    let handle = session
        .kernel()
        .unwrap()
        .open_historical_phase_secret_handle(&caller, DOMAIN, fixture.grant)
        .unwrap();
    assert!(
        session
            .load_historical_phase_secret(&caller, &handle)
            .unwrap()
            .same_secret(&fixture.secret)
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn preparation_qualification_precedes_material_io_and_missing_original_never_generates_a_key() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let fixture = fixture(&alice, &bob);
    let repository = TestRepository::default();
    let reads = Rc::new(Cell::new(0));
    let mut session = recipient(
        CountRepository {
            inner: repository.clone(),
            reads: reads.clone(),
        },
        &alice,
        &bob,
        &fixture,
    );
    let owner = alice.caller(session.kernel().unwrap());
    let viewer = bob.caller(session.kernel().unwrap());
    let plan = session
        .kernel()
        .unwrap()
        .plan_history_key_grant(
            &owner,
            DOMAIN,
            fixture.policy,
            &CanonicalSet::new(vec![bob.subject.user]),
            IntentNonce::from_bytes([0x79; 32]),
        )
        .unwrap();
    let before = reads.get();
    let records = repository.records.borrow().clone();
    assert!(matches!(
        session.prepare_history_key_grant_with_stored_secret(
            &viewer,
            &plan,
            &mut FailAfter(0, Entropy(0x80))
        ),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    ));
    for field in 0..3 {
        let mut changed = plan.clone();
        match field {
            0 => changed.source.distribution = ObjectId::from_bytes([0x80; 32]),
            1 => changed.recipients.base = fixture.policy,
            _ => changed.recipients.recipients[0].public_key = alice.receiving.public_key(),
        }
        assert!(matches!(
            session.prepare_history_key_grant_with_stored_secret(
                &owner,
                &changed,
                &mut FailAfter(0, Entropy(0x80))
            ),
            Err(IntentError::Rule(_))
        ));
    }
    assert_eq!(reads.get(), before);
    assert!(matches!(
        session.prepare_history_key_grant_with_stored_secret(
            &owner,
            &plan,
            &mut FailAfter(0, Entropy(0x80))
        ),
        Err(IntentError::UnknownPhaseSecret)
    ));
    assert_eq!(*repository.records.borrow(), records);
    let before = reads.get();
    session.lock().unwrap();
    assert!(matches!(
        session.prepare_history_key_grant_with_stored_secret(
            &owner,
            &plan,
            &mut FailAfter(0, Entropy(0x80))
        ),
        Err(IntentError::Rule(RuleError::Locked))
    ));
    assert_eq!(reads.get(), before);
}
