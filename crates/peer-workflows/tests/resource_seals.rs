use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;

use peer_workflows::{IntentError, ResourceSession};
use protocol_crypto::{EntropySource, EntropyUnavailable, ManagementSigningKey};
use protocol_types::control::ControlScope;
use protocol_types::seal::HistorySealIndex;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainProposal, Role};
use replica_kernel::files::OpenedResourceFact;
use replica_kernel::repository::{
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use replica_kernel::{
    ControlRecord, ControlStatus, ControlTransition, Request, RuleError, SignedRequest,
};

use crate::support;
use support::*;

const OTHER_RESOURCE: ResourceId = ResourceId::from_bytes([0xb1; 32]);

struct CountRepository {
    inner: TestRepository,
    reads: Rc<Cell<usize>>,
    commits: Rc<Cell<usize>>,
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
        self.commits.set(self.commits.get() + 1);
        self.inner.commit(transaction)
    }
}

#[derive(Default)]
struct NoEntropy {
    calls: usize,
}

impl EntropySource for NoEntropy {
    fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        self.calls += 1;
        Err(EntropyUnavailable)
    }
}

fn index(facts: &[&OpenedResourceFact]) -> HistorySealIndex {
    let mut claims: BTreeMap<ResourceId, Vec<FactId>> = BTreeMap::new();
    for fact in facts {
        claims
            .entry(fact.body().resource)
            .or_default()
            .push(fact.id());
    }
    HistorySealIndex::new(
        DOMAIN,
        claims
            .into_iter()
            .map(|(resource, facts)| (resource, CanonicalSet::new(facts)))
            .collect(),
    )
    .unwrap()
}

fn observe(
    session: &mut ResourceSession<impl Repository>,
    alice: &Actor,
    manager: &ManagementSigningKey,
    change: DomainChange,
    additions: &HistorySealIndex,
) -> (DomainControlId, DomainControlId) {
    let kernel = session.kernel().unwrap();
    let authority = kernel.authority(DOMAIN).unwrap();
    let base = authority.current_control().unwrap();
    let record = ControlRecord::sign(
        SignedRequest::sign(
            Request {
                scope: ControlScope::Domain(DOMAIN),
                predecessor: base,
                term: authority.manager().unwrap().term,
                requester: alice.reference(kernel),
                nonce: IntentNonce::from_bytes([0x61; 32]),
                action: DomainProposal {
                    change,
                    seal: additions.commitment(),
                },
            },
            &alice.device,
        )
        .unwrap(),
        alice.reference(kernel),
        manager,
    )
    .unwrap();
    let control = DomainControlId::from_object_id(record.object_id());
    session
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record)),
            &mut Entropy(0x62),
        )
        .unwrap();
    (control, base)
}

fn assert_unconfirmed(
    session: &ResourceSession<impl Repository>,
    control: DomainControlId,
    ids: &[FactId],
) {
    let authority = session.kernel().unwrap().authority(DOMAIN).unwrap();
    assert_eq!(authority.status(), ControlStatus::WaitingSeal);
    assert_eq!(authority.is_control_ready(control), Ok(false));
    for id in ids {
        assert!(!authority.is_confirmed(*id));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn one_resource_retention_and_cold_revalidation_never_complete_the_signed_domain() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let repository = TestRepository::default();
    let (mut session, manager) = setup_repository_ready(repository.clone(), &[&alice, &bob], 0xf0);
    let first = file(session.kernel().unwrap(), &alice, vec![], 1);
    let next = file(session.kernel().unwrap(), &alice, vec![first.id()], 2);
    let mut other_body = first.body().clone();
    other_body.resource = OTHER_RESOURCE;
    let other = seal_fact(session.kernel().unwrap(), &alice, other_body);
    let additions = index(&[&first, &next, &other]);
    let proof = additions.prove(RESOURCE);
    let originals = [first.original().clone(), next.original().clone()];
    let ids = [first.id(), next.id(), other.id()];
    let (control, base) = observe(
        &mut session,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Viewer),
        },
        &additions,
    );
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    session
        .retain_history_candidate(first.original(), &mut Entropy(0x6f))
        .unwrap();
    let receipt = session
        .retain_resource_seal(
            DOMAIN,
            control,
            RESOURCE,
            &proof,
            &[next.original().clone()],
            &mut Entropy(0x70),
        )
        .unwrap();
    assert_eq!(receipt.domain(), DOMAIN);
    assert_eq!(receipt.base(), base);
    assert_eq!(receipt.resource(), RESOURCE);
    assert_eq!(receipt.additions(), &additions.claims()[&RESOURCE]);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 2);
    assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
    assert_unconfirmed(&session, control, &ids);
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .can_read(bob.subject.user),
        Err(RuleError::NotAuthorized)
    );
    let caller = alice.caller(session.kernel().unwrap());
    assert!(matches!(
        session.kernel().unwrap().open_file_read(
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: next.id(),
                proofs: &[]
            }
        ),
        Err(RuleError::WaitingSeal)
    ));
    assert!(matches!(
        session.open_crypto_ready(&caller, DOMAIN),
        Err(IntentError::Rule(RuleError::WaitingSeal))
    ));
    assert_eq!(
        session.finish_domain(DOMAIN, control, &additions, &mut NoEntropy::default()),
        Err(IntentError::Rule(RuleError::MissingFact(other.id())))
    );

    let records = repository.records.borrow().clone();
    let mut session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x80),
    )
    .unwrap();
    assert_eq!(*repository.records.borrow(), records);
    let kernel = session.kernel().unwrap();
    assert_eq!(kernel.control_checkpoint(), checkpoint);
    assert_eq!(kernel.retained_fact_count(), 2);
    assert!(matches!(
        kernel.open_read(&alice.caller(kernel), DOMAIN, RESOURCE, &[]),
        Err(RuleError::WaitingSeal)
    ));
    assert_eq!(
        kernel
            .validate_resource_seal(DOMAIN, control, RESOURCE, &proof)
            .unwrap()
            .additions(),
        &proof.facts
    );
    assert_unconfirmed(&session, control, &ids);
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().can_read(bob.subject.user),
        Err(RuleError::NotAuthorized)
    );

    let mut entropy = NoEntropy::default();
    session
        .retain_resource_seal(DOMAIN, control, RESOURCE, &proof, &[], &mut entropy)
        .unwrap();
    session
        .retain_resource_seal(DOMAIN, control, RESOURCE, &proof, &originals, &mut entropy)
        .unwrap();
    assert_eq!(entropy.calls, 0);
    assert_eq!(*repository.records.borrow(), records);
    let other_proof = additions.prove(OTHER_RESOURCE);
    session
        .retain_resource_seal(
            DOMAIN,
            control,
            OTHER_RESOURCE,
            &other_proof,
            &[other.original().clone()],
            &mut Entropy(0x81),
        )
        .unwrap();
    assert_unconfirmed(&session, control, &ids);
    session
        .finish_domain(DOMAIN, control, &additions, &mut Entropy(0x82))
        .unwrap();
    let authority = session.kernel().unwrap().authority(DOMAIN).unwrap();
    assert_eq!(authority.is_control_ready(control), Ok(true));
    assert_eq!(authority.can_read(bob.subject.user), Ok(()));
    for id in ids {
        assert!(authority.is_confirmed(id));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resource_evidence_rejection_precedes_all_repository_io_and_entropy() {
    let alice = Actor::new(10);
    let repository = TestRepository::default();
    let reads = Rc::new(Cell::new(0));
    let commits = Rc::new(Cell::new(0));
    let (mut session, manager) = setup_repository_ready(
        CountRepository {
            inner: repository.clone(),
            reads: reads.clone(),
            commits: commits.clone(),
        },
        &[&alice],
        0xf0,
    );
    let first = file(session.kernel().unwrap(), &alice, vec![], 1);
    let next = file(session.kernel().unwrap(), &alice, vec![first.id()], 2);
    let mut other_body = first.body().clone();
    other_body.resource = OTHER_RESOURCE;
    let other = seal_fact(session.kernel().unwrap(), &alice, other_body);
    let additions = index(&[&first, &next, &other]);
    let proof = additions.prove(RESOURCE);
    let originals = vec![first.original().clone(), next.original().clone()];
    let (control, _) = observe(
        &mut session,
        &alice,
        &manager,
        DomainChange::Seal,
        &additions,
    );
    let before = (reads.get(), commits.get());
    let records = repository.records.borrow().clone();
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    let mut entropy = NoEntropy::default();
    let mut malformed = proof.clone();
    malformed.siblings.push(malformed.siblings[0].clone());
    let mut wrong_domain = originals.clone();
    wrong_domain[0].encrypted.header.context.domain = AccessDomainId::from_bytes([0xa1; 32]);
    let mut wrong_resource = originals.clone();
    wrong_resource[0] = other.original().clone();
    let another_domain = HistorySealIndex::new(
        AccessDomainId::from_bytes([0xa1; 32]),
        additions.claims().clone(),
    )
    .unwrap();
    let cases = [
        (
            "omitted original",
            RESOURCE,
            proof.clone(),
            vec![first.original().clone()],
            RuleError::NonClosedSeal,
        ),
        (
            "duplicate original",
            RESOURCE,
            proof.clone(),
            vec![first.original().clone(), first.original().clone()],
            RuleError::NonClosedSeal,
        ),
        (
            "wrong requested resource",
            OTHER_RESOURCE,
            proof.clone(),
            originals.clone(),
            RuleError::WrongScope,
        ),
        (
            "wrong public resource",
            RESOURCE,
            proof.clone(),
            wrong_resource,
            RuleError::WrongScope,
        ),
        (
            "wrong public domain",
            RESOURCE,
            proof.clone(),
            wrong_domain,
            RuleError::WrongScope,
        ),
        (
            "wrong proof domain",
            RESOURCE,
            another_domain.prove(RESOURCE),
            originals.clone(),
            RuleError::NonClosedSeal,
        ),
        (
            "substituted root",
            RESOURCE,
            index(&[&first]).prove(RESOURCE),
            vec![first.original().clone()],
            RuleError::NonClosedSeal,
        ),
        (
            "noncanonical path",
            RESOURCE,
            malformed,
            originals,
            RuleError::NonClosedSeal,
        ),
    ];
    for (name, resource, candidate, originals, expected) in cases {
        assert_eq!(
            session
                .retain_resource_seal(
                    DOMAIN,
                    control,
                    resource,
                    &candidate,
                    &originals,
                    &mut entropy
                )
                .unwrap_err(),
            IntentError::Rule(expected),
            "{name}"
        );
    }
    let absent = ResourceId::from_bytes([0xff; 32]);
    let absence = additions.prove(absent);
    let receipt = session
        .retain_resource_seal(DOMAIN, control, absent, &absence, &[], &mut entropy)
        .unwrap();
    assert!(receipt.additions().as_slice().is_empty());
    assert_eq!(entropy.calls, 0);
    assert_eq!((reads.get(), commits.get()), before);
    assert_eq!(*repository.records.borrow(), records);
    assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
    assert_unconfirmed(&session, control, &[first.id(), next.id(), other.id()]);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn retained_metadata_cannot_fill_a_signed_but_incorrect_resource_partition() {
    let alice = Actor::new(10);
    let reads = Rc::new(Cell::new(0));
    let commits = Rc::new(Cell::new(0));
    let (mut session, manager) = setup_repository_ready(
        CountRepository {
            inner: TestRepository::default(),
            reads: reads.clone(),
            commits: commits.clone(),
        },
        &[&alice],
        0xf0,
    );
    let mut body = file(session.kernel().unwrap(), &alice, vec![], 1)
        .body()
        .clone();
    body.resource = OTHER_RESOURCE;
    let other = seal_fact(session.kernel().unwrap(), &alice, body);
    let additions = HistorySealIndex::new(
        DOMAIN,
        BTreeMap::from([(RESOURCE, CanonicalSet::new(vec![other.id()]))]),
    )
    .unwrap();
    let proof = additions.prove(RESOURCE);
    let (control, _) = observe(
        &mut session,
        &alice,
        &manager,
        DomainChange::Seal,
        &additions,
    );
    assert_eq!(proof.verify(DOMAIN, additions.commitment()), Ok(()));
    let path = [(control, proof.clone())];
    let before_io = (reads.get(), commits.get());
    let mut entropy = NoEntropy::default();
    // Before the original arrives, both queries know only the signed claim.
    // The actual public header must still pass the independent evidence check.
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .missing_resource_seal_facts(DOMAIN, control, RESOURCE, &proof),
        Ok(CanonicalSet::new(vec![other.id()]))
    );
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .missing_resource_seal_chain_facts(DOMAIN, RESOURCE, &path),
        Ok(CanonicalSet::new(vec![other.id()]))
    );
    assert_eq!(
        session
            .retain_resource_seal(
                DOMAIN,
                control,
                RESOURCE,
                &proof,
                &[other.original().clone()],
                &mut entropy
            )
            .unwrap_err(),
        IntentError::Rule(RuleError::WrongScope)
    );
    assert_eq!((reads.get(), commits.get()), before_io);
    assert_eq!(entropy.calls, 0);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
    session
        .retain_history_candidate(other.original(), &mut Entropy(0x60))
        .unwrap();
    let before_io = (reads.get(), commits.get());
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .missing_resource_seal_facts(DOMAIN, control, RESOURCE, &proof),
        Err(RuleError::WrongScope)
    );
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .missing_resource_seal_chain_facts(DOMAIN, RESOURCE, &path),
        Err(RuleError::WrongScope)
    );
    assert_eq!(
        session.kernel().unwrap().check_resource_seal_evidence(
            DOMAIN,
            control,
            RESOURCE,
            &proof,
            &[]
        ),
        Err(RuleError::WrongScope)
    );
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .check_resource_seal_chain_evidence(DOMAIN, RESOURCE, &path, &[]),
        Err(RuleError::WrongScope)
    );
    assert_eq!(
        session
            .retain_resource_seal_chain(DOMAIN, RESOURCE, &path, &[], &mut entropy)
            .unwrap_err(),
        IntentError::Rule(RuleError::WrongScope)
    );
    assert_eq!((reads.get(), commits.get()), before_io);
    assert_eq!(entropy.calls, 0);
    assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 1);
    assert_unconfirmed(&session, control, &[other.id()]);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn a_signed_resource_leaf_cannot_confirm_an_unclosed_retained_candidate() {
    let alice = Actor::new(10);
    let (mut session, manager) = setup_ready(&[&alice]);
    let first = file(session.kernel().unwrap(), &alice, vec![], 1);
    let next = file(session.kernel().unwrap(), &alice, vec![first.id()], 2);
    session
        .retain_history_candidate(first.original(), &mut Entropy(0x70))
        .unwrap();
    let additions = index(&[&next]);
    let proof = additions.prove(RESOURCE);
    let (control, _) = observe(
        &mut session,
        &alice,
        &manager,
        DomainChange::Seal,
        &additions,
    );
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    assert_eq!(
        session
            .retain_resource_seal(
                DOMAIN,
                control,
                RESOURCE,
                &proof,
                &[next.original().clone()],
                &mut Entropy(0x71)
            )
            .unwrap_err(),
        IntentError::Rule(RuleError::NonClosedSeal)
    );
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 2);
    assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
    assert_unconfirmed(&session, control, &[first.id(), next.id()]);
    let session = ResourceSession::open(
        session.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0x80),
    )
    .unwrap();
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 2);
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .validate_resource_seal(DOMAIN, control, RESOURCE, &proof)
            .unwrap_err(),
        RuleError::NonClosedSeal
    );
    assert_unconfirmed(&session, control, &[first.id(), next.id()]);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn interrupted_resource_retention_recovers_originals_without_a_completion_receipt() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for committed in [false, true] {
        let repository = TestRepository::default();
        let remaining = Rc::new(Cell::new(None));
        let (mut session, manager) = setup_repository_ready(
            FaultAtRepository {
                inner: repository.clone(),
                remaining: remaining.clone(),
            },
            &[&alice, &bob],
            0xf0,
        );
        let first = file(session.kernel().unwrap(), &alice, vec![], 1);
        let next = file(session.kernel().unwrap(), &alice, vec![first.id()], 2);
        let additions = index(&[&first, &next]);
        let proof = additions.prove(RESOURCE);
        let originals = [first.original().clone(), next.original().clone()];
        let (control, _) = observe(
            &mut session,
            &alice,
            &manager,
            DomainChange::SetMember {
                user: bob.subject.user,
                role: Some(Role::Viewer),
            },
            &additions,
        );
        let checkpoint = session.kernel().unwrap().control_checkpoint();
        remaining.set(Some((2, committed)));
        assert_eq!(
            session
                .retain_resource_seal(
                    DOMAIN,
                    control,
                    RESOURCE,
                    &proof,
                    &originals,
                    &mut Entropy(0x70)
                )
                .unwrap_err(),
            IntentError::Repository(RepositoryError::OutcomeUnknown)
        );
        assert!(matches!(
            session.kernel(),
            Err(IntentError::RecoveryRequired)
        ));
        let cold =
            ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0x80))
                .unwrap();
        assert_eq!(
            cold.kernel().unwrap().retained_fact_count(),
            1 + u64::from(committed)
        );
        assert_unconfirmed(&cold, control, &[first.id(), next.id()]);
        assert_eq!(
            cold.kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .can_read(bob.subject.user),
            Err(RuleError::NotAuthorized)
        );
        drop(cold);
        session.recover(&mut Entropy(0x81)).unwrap();
        assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
        assert_eq!(session.kernel().unwrap().retained_fact_count(), 2);
        let records = repository.records.borrow().clone();
        let mut entropy = NoEntropy::default();
        session
            .retain_resource_seal(DOMAIN, control, RESOURCE, &proof, &originals, &mut entropy)
            .unwrap();
        assert_eq!(entropy.calls, 0);
        assert_eq!(*repository.records.borrow(), records);
        assert_unconfirmed(&session, control, &[first.id(), next.id()]);
        assert_eq!(
            session
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .can_read(bob.subject.user),
            Err(RuleError::NotAuthorized)
        );
    }
}
