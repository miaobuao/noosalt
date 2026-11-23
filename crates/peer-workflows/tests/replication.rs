#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]
use std::cell::{Cell, RefCell};
use std::rc::Rc;

use peer_workflows::{IntentError, ReplicaBodySelection, ResourceSession};
use protocol_crypto::{
    DeviceSigner, DeviceSigningKey, EntropySource, EntropyUnavailable, ManagementSigningKey,
};
use protocol_types::replication::SessionRole;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, Role};
use replica_kernel::files::SignedResourceFact;
use replica_kernel::identity::DeviceChanges;
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::repository::{
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use replica_kernel::{
    Appointment, ControlTransition, DeviceSession, Kernel, ReplicaIntake, RuleError,
};

mod support;
use support::*;

#[path = "support/file_body.rs"]
mod file_body;

#[cfg(not(target_arch = "wasm32"))]
#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;

#[path = "replication/body.rs"]
mod body;
#[cfg(not(target_arch = "wasm32"))]
#[path = "replication/conformance.rs"]
mod conformance;
#[path = "replication/control_evidence.rs"]
mod control_evidence;
#[path = "replication/domain_seal.rs"]
mod domain_seal;
#[path = "replication/fetch.rs"]
mod fetch;
#[path = "replication/inventory.rs"]
mod inventory;
#[cfg(not(target_arch = "wasm32"))]
#[path = "replication/inventory_conformance.rs"]
mod inventory_conformance;
#[path = "replication/rounds.rs"]
mod rounds;
#[path = "replication/seals.rs"]
mod seals;
#[path = "replication/source.rs"]
mod source;

type Session = ResourceSession<TestRepository>;
type Link = (AuthenticatedConnection, DeviceSession);
type ReadCallback = Rc<RefCell<Option<Box<dyn FnOnce()>>>>;

#[derive(Clone, Default)]
struct Audit {
    reads: Rc<Cell<usize>>,
    commits: Rc<Cell<usize>>,
    on_read: ReadCallback,
    on_commit: ReadCallback,
}

struct AuditedRepository<R = TestRepository> {
    inner: R,
    audit: Audit,
}

impl<R: Repository> Repository for AuditedRepository<R> {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }

    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.audit.reads.set(self.audit.reads.get() + 1);
        if let Some(callback) = self.audit.on_read.borrow_mut().take() {
            callback();
        }
        self.inner.read(key)
    }

    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        self.audit.commits.set(self.audit.commits.get() + 1);
        let result = self.inner.commit(transaction);
        if let Some(callback) = self.audit.on_commit.borrow_mut().take() {
            callback();
        }
        result
    }
}

struct NoEntropy;

impl EntropySource for NoEntropy {
    fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        panic!("rejection or retained retry consumed entropy");
    }
}

fn connect(a: &Kernel, alice: &Actor, b: &Kernel, bob: &Actor) -> (Link, Link) {
    let connection = AuthenticatedConnection::new(
        alice.genesis.device.endpoint,
        bob.genesis.device.endpoint,
        SessionRole::Initiator,
    );
    let reverse = AuthenticatedConnection::new(
        bob.genesis.device.endpoint,
        alice.genesis.device.endpoint,
        SessionRole::Responder,
    );
    let mut entropy = Entropy(0x90);
    let a_start = a
        .begin_device_session(
            &alice.caller(a),
            &connection,
            PROFILE,
            bob.subject,
            &mut entropy,
        )
        .unwrap();
    let b_start = b
        .begin_device_session(
            &bob.caller(b),
            &reverse,
            PROFILE,
            alice.subject,
            &mut entropy,
        )
        .unwrap();
    let hello = a_start.hello().clone();
    let a_pending = a
        .prove_device_session(a_start, b_start.hello(), &alice.device)
        .unwrap();
    let b_pending = b
        .prove_device_session(b_start, &hello, &bob.device)
        .unwrap();
    let proof = a_pending.proof().clone();
    let a_session = a
        .finish_device_session(a_pending, b_pending.proof())
        .unwrap();
    let b_session = b.finish_device_session(b_pending, &proof).unwrap();
    ((connection, a_session), (reverse, b_session))
}

fn snapshot(session: Session) -> (Session, TestRepository) {
    let source = session.into_repository();
    let copy = TestRepository {
        records: Rc::new(RefCell::new(source.records.borrow().clone())),
    };
    let source = ResourceSession::open(source, STORE, store_key(), &mut Entropy(0xf1)).unwrap();
    (source, copy)
}

fn sessions<R: Repository>(
    alice: &Actor,
    bob: &Actor,
    wrap: impl FnOnce(TestRepository) -> R,
) -> (
    Session,
    ResourceSession<R>,
    TestRepository,
    ManagementSigningKey,
) {
    let (mut sender, manager) = setup_ready(&[alice, bob]);
    set_member_ready(
        &mut sender,
        alice,
        &manager,
        bob.subject.user,
        Some(Role::Viewer),
        vec![],
        0x60,
    );
    // Trusted setup installs identical confirmed control/key evidence, not a
    // network bootstrap path. Resource metadata is deliberately absent here.
    let (sender, repository) = snapshot(sender);
    let receiver = ResourceSession::open(
        wrap(repository.clone()),
        STORE,
        store_key(),
        &mut Entropy(0xf2),
    )
    .unwrap();
    (sender, receiver, repository, manager)
}

fn receive(
    receiver: &mut ResourceSession<impl Repository>,
    intake: &ReplicaIntake,
    link: &Link,
    original: &SignedResourceFact,
) -> Result<FactId, IntentError> {
    receiver.receive_replica_candidate(intake, &link.0, original.id(), original, &mut Entropy(0xa0))
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn authenticated_metadata_transfer_converges_in_causal_order_and_retries_without_io() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let (mut sender, mut receiver, repository, _) =
        sessions(&alice, &bob, |inner| AuditedRepository {
            inner,
            audit: audit.clone(),
        });
    let first = file(sender.kernel().unwrap(), &alice, vec![], 1);
    let second = file(sender.kernel().unwrap(), &alice, vec![first.id()], 2);
    for fact in [&first, &second] {
        sender
            .retain_history_candidate(fact.original(), &mut Entropy(0x70))
            .unwrap();
    }
    let (out, incoming) = connect(
        sender.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );
    let view = sender
        .kernel()
        .unwrap()
        .open_replica_view(&out.1, &out.0, target(), &[])
        .unwrap();
    let intake = receiver
        .kernel()
        .unwrap()
        .open_replica_intake(&incoming.1, &incoming.0, target())
        .unwrap();
    assert_eq!(intake.target(), target());
    let inventory = sender
        .kernel()
        .unwrap()
        .replica_inventory(&view, &out.0, ResourceKind::File)
        .unwrap();
    let missing = |receiver: &ResourceSession<AuditedRepository>| {
        receiver
            .kernel()
            .unwrap()
            .missing_replica_facts(&intake, &incoming.0, &inventory)
            .unwrap()
    };
    assert_eq!(missing(&receiver), inventory);
    let checkpoint = receiver.kernel().unwrap().control_checkpoint();
    let commits = audit.commits.get();
    assert_eq!(
        receive(&mut receiver, &intake, &incoming, second.original()),
        Err(IntentError::Rule(RuleError::MissingFact(first.id())))
    );
    assert_eq!(audit.commits.get(), commits);
    assert_eq!(receiver.kernel().unwrap().control_checkpoint(), checkpoint);
    for fact in [&first, &second] {
        let original = sender
            .kernel()
            .unwrap()
            .replica_fact(&view, &out.0, fact.id())
            .unwrap();
        assert_eq!(
            receive(&mut receiver, &intake, &incoming, original),
            Ok(fact.id())
        );
    }
    assert!(missing(&receiver).as_slice().is_empty());
    let reader = receiver
        .kernel()
        .unwrap()
        .open_read(
            &bob.caller(receiver.kernel().unwrap()),
            DOMAIN,
            RESOURCE,
            &[],
        )
        .unwrap();
    assert_eq!(
        receiver
            .kernel()
            .unwrap()
            .file_history(&reader)
            .unwrap()
            .versions(),
        &[first.id(), second.id()]
    );
    let before = (
        audit.reads.get(),
        audit.commits.get(),
        repository.records.borrow().clone(),
    );
    for _ in 0..3 {
        for fact in [&second, &first] {
            assert_eq!(
                receiver.receive_replica_candidate(
                    &intake,
                    &incoming.0,
                    fact.id(),
                    fact.original(),
                    &mut NoEntropy
                ),
                Ok(fact.id())
            );
        }
    }
    assert_eq!(
        (
            audit.reads.get(),
            audit.commits.get(),
            repository.records.borrow().clone()
        ),
        before
    );
    let recovered =
        ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0xf3)).unwrap();
    assert_eq!(recovered.kernel().unwrap().retained_fact_count(), 2);
    assert_eq!(
        recovered
            .kernel()
            .unwrap()
            .missing_replica_facts(&intake, &incoming.0, &inventory),
        Err(RuleError::StaleGeneration)
    );
    let (_, fresh) = connect(
        sender.kernel().unwrap(),
        &alice,
        recovered.kernel().unwrap(),
        &bob,
    );
    let fresh_intake = recovered
        .kernel()
        .unwrap()
        .open_replica_intake(&fresh.1, &fresh.0, target())
        .unwrap();
    assert!(
        recovered
            .kernel()
            .unwrap()
            .missing_replica_facts(&fresh_intake, &fresh.0, &inventory)
            .unwrap()
            .as_slice()
            .is_empty()
    );
    let reader = recovered
        .kernel()
        .unwrap()
        .open_read(
            &bob.caller(recovered.kernel().unwrap()),
            DOMAIN,
            RESOURCE,
            &[],
        )
        .unwrap();
    for fact in [&first, &second] {
        assert_eq!(
            recovered
                .kernel()
                .unwrap()
                .read_fact(&reader, fact.id())
                .unwrap()
                .original(),
            fact.original()
        );
        assert!(
            !recovered
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .is_confirmed(fact.id())
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn exact_request_and_resource_scope_are_checked_before_material_io_and_on_retained_retries() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let (sender, mut receiver, _, _) = sessions(&alice, &bob, |inner| AuditedRepository {
        inner,
        audit: audit.clone(),
    });
    let fact = file(sender.kernel().unwrap(), &alice, vec![], 1);
    let (_, incoming) = connect(
        sender.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );
    let intake = receiver
        .kernel()
        .unwrap()
        .open_replica_intake(&incoming.1, &incoming.0, target())
        .unwrap();
    let before = (audit.reads.get(), audit.commits.get());
    let unknown = FactId::from_object_id(ObjectId::from_bytes([0xff; 32]));
    assert_eq!(
        receiver.receive_replica_candidate(
            &intake,
            &incoming.0,
            unknown,
            fact.original(),
            &mut NoEntropy
        ),
        Err(IntentError::Rule(RuleError::WrongScope))
    );
    for other_domain in [false, true] {
        let mut substituted = fact.original().clone();
        if other_domain {
            substituted.encrypted.header.context.domain = AccessDomainId::from_bytes([0xfe; 32]);
        } else {
            substituted.encrypted.header.context.resource = ResourceId::from_bytes([0xfd; 32]);
        }
        assert_eq!(
            receiver.receive_replica_candidate(
                &intake,
                &incoming.0,
                substituted.id(),
                &substituted,
                &mut NoEntropy
            ),
            Err(IntentError::Rule(RuleError::WrongScope))
        );
    }
    assert_eq!((audit.reads.get(), audit.commits.get()), before);
    let mut forged = fact.original().clone();
    forged.signature = Ed25519Signature::from_bytes([0; 64]);
    assert_eq!(
        receiver.receive_replica_candidate(
            &intake,
            &incoming.0,
            forged.id(),
            &forged,
            &mut NoEntropy
        ),
        Err(IntentError::Rule(RuleError::Crypto(
            protocol_crypto::CryptoError::InvalidSignature
        )))
    );
    let mut corrupted = fact.original().encrypted.clone();
    corrupted.ciphertext[0] ^= 1;
    let corrupted = protocol_crypto::sign_fact_envelope(corrupted, &alice.device).unwrap();
    assert_eq!(
        receiver.receive_replica_candidate(
            &intake,
            &incoming.0,
            corrupted.id(),
            &corrupted,
            &mut NoEntropy
        ),
        Err(IntentError::Rule(RuleError::Crypto(
            protocol_crypto::CryptoError::AuthenticationFailed
        )))
    );
    assert_eq!(audit.commits.get(), before.1);
    assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);
    receive(&mut receiver, &intake, &incoming, fact.original()).unwrap();
    let mut incoming = incoming;
    incoming.1.close();
    let before = (audit.reads.get(), audit.commits.get());
    assert_eq!(
        receiver.receive_replica_candidate(
            &intake,
            &incoming.0,
            fact.id(),
            fact.original(),
            &mut NoEntropy
        ),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    assert_eq!((audit.reads.get(), audit.commits.get()), before);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn current_membership_and_cached_old_material_do_not_authorize_an_undisclosed_source() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut sender, manager) = setup_ready(&[&alice, &bob]);
    let old = file(sender.kernel().unwrap(), &alice, vec![], 1);
    sender
        .retain_history_candidate(old.original(), &mut Entropy(0x70))
        .unwrap();
    set_member_ready(
        &mut sender,
        &alice,
        &manager,
        bob.subject.user,
        Some(Role::Viewer),
        vec![old.id()],
        0x60,
    );
    let (sender, repository) = snapshot(sender);
    let audit = Audit::default();
    let mut receiver = ResourceSession::open(
        AuditedRepository {
            inner: repository.clone(),
            audit: audit.clone(),
        },
        STORE,
        store_key(),
        &mut Entropy(0xf2),
    )
    .unwrap();
    let (_, incoming) = connect(
        sender.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );
    let intake = receiver
        .kernel()
        .unwrap()
        .open_replica_intake(&incoming.1, &incoming.0, target())
        .unwrap();
    let before = (
        audit.reads.get(),
        audit.commits.get(),
        repository.records.borrow().clone(),
    );
    assert_eq!(
        receiver.receive_replica_candidate(
            &intake,
            &incoming.0,
            old.id(),
            old.original(),
            &mut NoEntropy
        ),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    );
    assert_eq!(
        (
            audit.reads.get(),
            audit.commits.get(),
            repository.records.borrow().clone()
        ),
        before
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn material_io_cannot_extend_a_closed_or_dropped_issuing_session() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for drop_session in [false, true] {
        let audit = Audit::default();
        let (sender, mut receiver, _, _) = sessions(&alice, &bob, |inner| AuditedRepository {
            inner,
            audit: audit.clone(),
        });
        let fact = file(sender.kernel().unwrap(), &alice, vec![], 1);
        let (_, incoming) = connect(
            sender.kernel().unwrap(),
            &alice,
            receiver.kernel().unwrap(),
            &bob,
        );
        let intake = receiver
            .kernel()
            .unwrap()
            .open_replica_intake(&incoming.1, &incoming.0, target())
            .unwrap();
        let issuing = Rc::new(RefCell::new(Some(incoming.1)));
        let close = issuing.clone();
        *audit.on_read.borrow_mut() = Some(Box::new(move || {
            if drop_session {
                close.borrow_mut().take();
            } else {
                close.borrow_mut().as_mut().unwrap().close();
            }
        }));
        let before = audit.commits.get();
        assert_eq!(
            receiver.receive_replica_candidate(
                &intake,
                &incoming.0,
                fact.id(),
                fact.original(),
                &mut NoEntropy
            ),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        assert_eq!(audit.commits.get(), before);
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), 0);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn pending_seal_metadata_is_received_without_requiring_or_completing_a_replica_view() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut sender, mut receiver, _, manager) = sessions(&alice, &bob, |inner| inner);
    let root = file(sender.kernel().unwrap(), &alice, vec![], 1);
    sender
        .retain_history_candidate(root.original(), &mut Entropy(0x70))
        .unwrap();
    let unknown = FactId::from_object_id(ObjectId::from_bytes([0xfe; 32]));
    let other = ResourceId::from_bytes([0xfd; 32]);
    let index = protocol_types::seal::HistorySealIndex::new(
        DOMAIN,
        [
            (RESOURCE, CanonicalSet::new(vec![root.id()])),
            (other, CanonicalSet::new(vec![unknown])),
        ]
        .into(),
    )
    .unwrap();
    let mut proposal = domain_record(
        sender.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::Seal,
        vec![root.id()],
        0x61,
    )
    .request
    .body
    .clone();
    proposal.action.seal = index.commitment();
    let record = replica_kernel::ControlRecord::sign(
        replica_kernel::SignedRequest::sign(proposal, &alice.device).unwrap(),
        alice.reference(sender.kernel().unwrap()),
        &manager,
    )
    .unwrap();
    let control = DomainControlId::from_object_id(record.object_id());
    for session in [&mut sender, &mut receiver] {
        session
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(record.clone())),
                &mut Entropy(0x72),
            )
            .unwrap();
    }
    let proofs = [(control, index.prove(RESOURCE))];
    let (out, incoming) = connect(
        sender.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &bob,
    );
    assert!(
        matches!(receiver.kernel().unwrap().open_replica_view(&incoming.1, &incoming.0, target(), &proofs), Err(RuleError::MissingFact(id)) if id == root.id())
    );
    let view = sender
        .kernel()
        .unwrap()
        .open_replica_view(&out.1, &out.0, target(), &proofs)
        .unwrap();
    let intake = receiver
        .kernel()
        .unwrap()
        .open_replica_intake(&incoming.1, &incoming.0, target())
        .unwrap();
    let original = sender
        .kernel()
        .unwrap()
        .replica_fact(&view, &out.0, root.id())
        .unwrap();
    receive(&mut receiver, &intake, &incoming, original).unwrap();
    assert!(
        receiver
            .kernel()
            .unwrap()
            .open_replica_view(&incoming.1, &incoming.0, target(), &proofs)
            .is_ok()
    );
    assert_eq!(
        receiver.finish_domain(DOMAIN, control, &index, &mut NoEntropy),
        Err(IntentError::Rule(RuleError::MissingFact(unknown)))
    );
    assert!(
        !receiver
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .is_confirmed(root.id())
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn uncertain_candidate_transactions_recover_through_the_original_journal_and_fresh_authentication()
{
    use std::future::Future;
    use std::pin::Pin;
    use std::task::{Context, Waker};

    fn ready(wait: &mut (impl Future<Output = ()> + Unpin)) -> bool {
        Pin::new(wait)
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_ready()
    }

    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for (committed, seeded) in [(false, false), (true, false), (false, true), (true, true)] {
        let fault = Rc::new(Cell::new(None));
        let (sender, mut receiver, repository, _) =
            sessions(&alice, &bob, |inner| FaultRepository {
                inner,
                fault: fault.clone(),
            });
        let root = file(sender.kernel().unwrap(), &alice, vec![], 1);
        let fact = if seeded {
            receiver
                .retain_history_candidate(root.original(), &mut Entropy(0x71))
                .unwrap();
            file(sender.kernel().unwrap(), &alice, vec![root.id()], 2)
        } else {
            root
        };
        let basis = u64::from(seeded);
        let (_, incoming) = connect(
            sender.kernel().unwrap(),
            &alice,
            receiver.kernel().unwrap(),
            &bob,
        );
        let intake = receiver
            .kernel()
            .unwrap()
            .open_replica_intake(&incoming.1, &incoming.0, target())
            .unwrap();
        let source = source::open(&receiver, &incoming, target(), ResourceKind::File);
        let mut changed = source.changed();
        let mut invalidated = source.invalidated();
        assert!(!ready(&mut changed));
        assert!(!ready(&mut invalidated));
        fault.set(Some(if committed {
            Fault::AfterCommit
        } else {
            Fault::BeforeCommit
        }));
        assert_eq!(
            receive(&mut receiver, &intake, &incoming, fact.original()),
            Err(IntentError::Repository(if committed {
                RepositoryError::OutcomeUnknown
            } else {
                RepositoryError::Unavailable
            }))
        );
        assert!(matches!(
            receiver.kernel(),
            Err(IntentError::RecoveryRequired)
        ));
        // Retention wakes local work before its transaction outcome is known.
        // A wake cannot authorize output through the blocked service.
        assert!(ready(&mut changed));
        assert_eq!(ready(&mut invalidated), !seeded);
        assert_eq!(
            receiver.reply_replica_metadata(
                &source,
                &incoming.0,
                protocol_types::replication::ReplicaMetadataRequest::Commitment,
            ),
            Err(IntentError::RecoveryRequired)
        );
        let mut recovered =
            ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0xf3)).unwrap();
        assert_eq!(
            recovered.kernel().unwrap().retained_fact_count(),
            basis + u64::from(committed)
        );
        let (_, fresh) = connect(
            sender.kernel().unwrap(),
            &alice,
            recovered.kernel().unwrap(),
            &bob,
        );
        let fresh_intake = recovered
            .kernel()
            .unwrap()
            .open_replica_intake(&fresh.1, &fresh.0, target())
            .unwrap();
        let fresh_source = source::open(&recovered, &fresh, target(), ResourceKind::File);
        let mut fresh_changed = fresh_source.changed();
        assert!(!ready(&mut fresh_changed));
        assert_eq!(
            recovered.check_replica_metadata_source(&source, &fresh.0),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        receive(&mut recovered, &fresh_intake, &fresh, fact.original()).unwrap();
        assert_eq!(ready(&mut fresh_changed), !committed);
        assert_eq!(recovered.kernel().unwrap().retained_fact_count(), basis + 1);
        receiver.recover(&mut Entropy(0xf4)).unwrap();
        assert_eq!(receiver.kernel().unwrap().retained_fact_count(), basis + 1);
        assert!(ready(&mut changed));
        assert!(ready(&mut invalidated));
        assert_eq!(
            receiver.check_replica_metadata_source(&source, &incoming.0),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        assert_eq!(
            receive(&mut receiver, &intake, &incoming, fact.original()),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn a_current_forwarder_delivers_a_confirmed_retired_authors_original_to_a_partial_replica() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);
    let (mut sender, manager) = setup_ready(&[&alice, &bob, &carol]);
    for (member, role, nonce) in [(&bob, Role::Editor, 0x60), (&carol, Role::Viewer, 0x61)] {
        set_member(
            &mut sender,
            &alice,
            &manager,
            member.subject.user,
            Some(role),
            vec![],
            nonce,
        );
    }
    make_ready(&mut sender, &alice, &manager, vec![]);
    let (mut sender, repository) = snapshot(sender);
    let mut receiver =
        ResourceSession::open(repository, STORE, store_key(), &mut Entropy(0xf2)).unwrap();
    let fact = file(sender.kernel().unwrap(), &bob, vec![], 1);
    let unconfirmed = file(sender.kernel().unwrap(), &bob, vec![fact.id()], 2);
    sender
        .retain_history_candidate(fact.original(), &mut Entropy(0x70))
        .unwrap();
    sender
        .retain_history_candidate(unconfirmed.original(), &mut Entropy(0x70))
        .unwrap();
    let index = seal_index(sender.kernel().unwrap(), vec![fact.id()]);
    let record = domain_record(
        sender.kernel().unwrap(),
        &alice,
        &manager,
        DomainChange::Seal,
        vec![fact.id()],
        0x62,
    );
    let control = DomainControlId::from_object_id(record.object_id());
    for session in [&mut sender, &mut receiver] {
        session
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(record.clone())),
                &mut Entropy(0x71),
            )
            .unwrap();
    }
    sender
        .finish_domain(DOMAIN, control, &index, &mut Entropy(0x72))
        .unwrap();
    assert!(
        sender
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .is_confirmed(fact.id())
    );
    let next = DeviceSigningKey::generate(&mut Entropy(0x80)).unwrap();
    let registration = replica_kernel::identity::DeviceRegistration::sign(
        bob.subject.user,
        EndpointId::from_bytes([0x81; 32]),
        bob.receiving.public_key(),
        &next,
    )
    .unwrap();
    let next_manager = ManagementSigningKey::generate(
        protocol_types::control::ControlScope::User(bob.subject.user),
        &mut Entropy(0x82),
    )
    .unwrap();
    let retirement = user_record(
        &bob,
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![registration],
            retire: CanonicalSet::new(vec![bob.subject.device]),
            next_manager: Some(
                Appointment::new(
                    1,
                    Subject {
                        user: bob.subject.user,
                        device: next.device_id(),
                    },
                    &next_manager,
                )
                .unwrap(),
            ),
        },
        0x83,
    );
    for session in [&mut sender, &mut receiver] {
        session
            .apply_control(
                ControlTransition::ObserveUser(Box::new(retirement.clone())),
                &mut Entropy(0x73),
            )
            .unwrap();
    }
    let (out, incoming) = connect(
        sender.kernel().unwrap(),
        &alice,
        receiver.kernel().unwrap(),
        &carol,
    );
    let view = sender
        .kernel()
        .unwrap()
        .open_replica_view(&out.1, &out.0, target(), &[])
        .unwrap();
    let intake = receiver
        .kernel()
        .unwrap()
        .open_replica_intake(&incoming.1, &incoming.0, target())
        .unwrap();
    let original = sender
        .kernel()
        .unwrap()
        .replica_fact(&view, &out.0, fact.id())
        .unwrap();
    assert_eq!(original, fact.original());
    assert_eq!(
        sender
            .kernel()
            .unwrap()
            .replica_fact(&view, &out.0, unconfirmed.id()),
        Err(RuleError::NotAuthorized)
    );
    assert_eq!(
        receive(&mut receiver, &intake, &incoming, original),
        Ok(fact.id())
    );
    // Even if a forwarding peer ignores its own output gate, retaining an
    // original cannot promote its retired, unconfirmed author to current state.
    receive(&mut receiver, &intake, &incoming, unconfirmed.original()).unwrap();
    let proofs = [(control, index.prove(RESOURCE))];
    let partial = receiver
        .kernel()
        .unwrap()
        .open_replica_view(&incoming.1, &incoming.0, target(), &proofs)
        .unwrap();
    assert_eq!(
        receiver
            .kernel()
            .unwrap()
            .replica_fact(&partial, &incoming.0, fact.id()),
        Ok(fact.original())
    );
    assert_eq!(
        receiver
            .kernel()
            .unwrap()
            .replica_inventory(&partial, &incoming.0, ResourceKind::File),
        Ok(CanonicalSet::new(vec![fact.id()]))
    );
    receiver
        .finish_domain(DOMAIN, control, &index, &mut Entropy(0x74))
        .unwrap();
    assert!(
        receiver
            .kernel()
            .unwrap()
            .authority(DOMAIN)
            .unwrap()
            .is_confirmed(fact.id())
    );
    let recovered = ResourceSession::open(
        receiver.into_repository(),
        STORE,
        store_key(),
        &mut Entropy(0xf3),
    )
    .unwrap();
    assert_eq!(recovered.kernel().unwrap().retained_fact_count(), 2);
    let reader = recovered
        .kernel()
        .unwrap()
        .open_read(
            &carol.caller(recovered.kernel().unwrap()),
            DOMAIN,
            RESOURCE,
            &[],
        )
        .unwrap();
    assert_eq!(
        recovered
            .kernel()
            .unwrap()
            .file_history(&reader)
            .unwrap()
            .versions(),
        &[fact.id()]
    );
    assert_eq!(
        recovered
            .kernel()
            .unwrap()
            .read_fact(&reader, unconfirmed.id()),
        Err(RuleError::ClosedPhase)
    );
}
