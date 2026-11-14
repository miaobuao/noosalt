use std::cell::{Cell, RefCell};
use std::rc::Rc;

use resource_core::authority::{DomainChange, DomainProposal, Role};
use resource_core::files::{OpenedResourceFact, ResourceMetadata};
use resource_core::objects::{ManifestNode, ManifestPosition, seal_chunk, seal_manifest};
use resource_core::repository::{Repository, RepositoryError, RepositoryTransaction, StoredRecord};
use resource_core::{ControlRecord, ControlStatus, ControlTransition, RuleError};
use resource_crypto::{EntropySource, EntropyUnavailable, ManagementSigningKey};
use resource_service::{
    FileContentRef, FileReadCheckpoint, FileReadStep, IntentError, ResourceSession,
};
use resource_types::cipher::CipherObjectV1;
use resource_types::codec::WireValue;
use resource_types::seal::HistorySealIndex;
use resource_types::*;

mod support;
use support::objects::CountObjects;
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

fn complete_producer_step(
    producer: &mut ResourceSession<TestRepository>,
    alice: &Actor,
    manager: &ManagementSigningKey,
    change: DomainChange,
    facts: &[&OpenedResourceFact],
    nonce: u8,
) -> (ControlRecord<DomainProposal>, HistorySealIndex) {
    let mut entropy = Entropy(nonce);
    for fact in facts {
        producer
            .retain_history_candidate(fact.original(), &mut entropy)
            .unwrap();
    }
    let ids: Vec<_> = facts.iter().map(|fact| fact.id()).collect();
    let index = producer
        .kernel()
        .unwrap()
        .history_seal_index(DOMAIN, &CanonicalSet::new(ids.clone()))
        .unwrap();
    let record = domain_record(
        producer.kernel().unwrap(),
        alice,
        manager,
        change,
        ids,
        nonce,
    );
    producer
        .apply_control(
            ControlTransition::ObserveDomain(Box::new(record.clone())),
            &mut entropy,
        )
        .unwrap();
    producer
        .finish_domain(
            DOMAIN,
            DomainControlId::from_object_id(record.object_id()),
            &index,
            &mut entropy,
        )
        .unwrap();
    (record, index)
}

fn cache_binary_body(
    session: &mut ResourceSession<impl Repository>,
    objects: &mut CountObjects,
) -> (FileContentRef, CipherObjectV1, Vec<u8>) {
    let mut entropy = Entropy(0x55);
    let index = support::imports::index();
    let parts: [&[u8]; 3] = [b"shared\0", b"\xffresource", b" tail\x80"];
    let mut descriptors = Vec::new();
    for part in parts {
        let chunk = seal_chunk(&index, part, &mut entropy).unwrap();
        session
            .cache_object(objects, &chunk.object, &mut entropy)
            .unwrap();
        descriptors.push(chunk.descriptor);
    }
    let root = seal_manifest(
        DOMAIN,
        &ManifestNode::Leaf(descriptors),
        ManifestPosition::Root,
        &mut entropy,
    )
    .unwrap();
    session
        .cache_object(objects, &root.object, &mut entropy)
        .unwrap();
    (
        FileContentRef::new(root.descriptor).unwrap(),
        root.object,
        parts.concat(),
    )
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn resource_chains_reauthorize_binary_ranges_and_cold_checkpoints_without_completing_controls() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let repository = TestRepository::default();
    let reads = Rc::new(Cell::new(0));
    let commits = Rc::new(Cell::new(0));
    let (mut session, manager) = setup_repository_ready(
        CountRepository {
            inner: repository.clone(),
            reads: reads.clone(),
            commits: commits.clone(),
        },
        &[&alice, &bob],
        0xf0,
    );
    let anchor = session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();
    let mut objects = CountObjects::default();
    let (content, root_object, binary) = cache_binary_body(&mut session, &mut objects);
    // The producer shares the original committed bootstrap, not subsequent writes.
    let producer_repository = TestRepository {
        records: Rc::new(RefCell::new(repository.records.borrow().clone())),
    };
    let mut producer =
        ResourceSession::open(producer_repository, STORE, store_key(), &mut Entropy(0x60)).unwrap();
    let mut first_body = file(producer.kernel().unwrap(), &alice, vec![], 1)
        .body()
        .clone();
    let ResourceMetadata::File(version) = &mut first_body.metadata else {
        unreachable!()
    };
    version.content = content;
    let first = seal_fact(producer.kernel().unwrap(), &alice, first_body);
    let mut other_body = first.body().clone();
    other_body.resource = OTHER_RESOURCE;
    let other = seal_fact(producer.kernel().unwrap(), &alice, other_body);
    let (first_control, first_index) = complete_producer_step(
        &mut producer,
        &alice,
        &manager,
        DomainChange::Seal,
        &[&first, &other],
        0x61,
    );
    let mut other_next_body = other.body().clone();
    other_next_body.policy = producer
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .current_control()
        .unwrap();
    other_next_body.parents = CanonicalSet::new(vec![other.id()]);
    let other_next = seal_fact(producer.kernel().unwrap(), &alice, other_next_body);
    let (absence_control, absence_index) = complete_producer_step(
        &mut producer,
        &alice,
        &manager,
        DomainChange::Seal,
        &[&other_next],
        0x62,
    );
    let mut next_body = file(producer.kernel().unwrap(), &alice, vec![first.id()], 2)
        .body()
        .clone();
    next_body.metadata = first.body().metadata.clone();
    let next = seal_fact(producer.kernel().unwrap(), &alice, next_body);
    let (last_control, last_index) = complete_producer_step(
        &mut producer,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Viewer),
        },
        &[&next],
        0x63,
    );
    let controls = [&first_control, &absence_control, &last_control]
        .map(|record| DomainControlId::from_object_id(record.object_id()));
    let proofs = [
        (controls[0], first_index.prove(RESOURCE)),
        (controls[1], absence_index.prove(RESOURCE)),
        (controls[2], last_index.prove(RESOURCE)),
    ];
    assert!(proofs[1].1.facts.as_slice().is_empty());
    assert_eq!(next.body().policy, controls[1]);
    for record in [first_control, absence_control, last_control] {
        session
            .apply_control(
                ControlTransition::ObserveDomain(Box::new(record)),
                &mut Entropy(0x70),
            )
            .unwrap();
    }
    for fact in [&first, &next] {
        session
            .retain_history_candidate(fact.original(), &mut Entropy(0x71))
            .unwrap();
    }
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    let records = repository.records.borrow().clone();
    for cold in [false, true] {
        if cold {
            session = ResourceSession::open(
                session.into_repository(),
                STORE,
                store_key(),
                &mut Entropy(0x80),
            )
            .unwrap();
        }
        let mut entropy = NoEntropy::default();
        for fact in [&first, &next] {
            assert_eq!(
                session.retain_history_candidate(fact.original(), &mut entropy),
                Ok(fact.id())
            );
        }
        assert_eq!(entropy.calls, 0);
        assert_eq!(*repository.records.borrow(), records);
        let before_io = (reads.get(), commits.get());
        let kernel = session.kernel().unwrap();
        let receipt = kernel
            .validate_resource_seal_chain(DOMAIN, RESOURCE, &proofs)
            .unwrap();
        assert_eq!(receipt.domain(), DOMAIN);
        assert_eq!(receipt.resource(), RESOURCE);
        assert_eq!(receipt.base(), anchor);
        assert_eq!(receipt.through(), controls[2]);
        assert_eq!(receipt.proofs(), proofs.as_slice());
        assert_eq!(
            kernel
                .validate_resource_seal(DOMAIN, controls[2], RESOURCE, &proofs[2].1)
                .unwrap_err(),
            RuleError::WaitingSeal
        );
        assert_eq!(
            kernel
                .validate_resource_seal_chain(
                    DOMAIN,
                    RESOURCE,
                    &[proofs[0].clone(), proofs[2].clone()]
                )
                .unwrap_err(),
            RuleError::NonClosedSeal
        );
        assert_eq!(kernel.control_checkpoint(), checkpoint);
        assert_eq!(kernel.retained_fact_count(), 2);
        let authority = kernel.authority(DOMAIN).unwrap();
        assert_eq!(authority.status(), ControlStatus::WaitingSeal);
        assert_eq!(
            authority.can_read(bob.subject.user),
            Err(RuleError::NotAuthorized)
        );
        for control in controls {
            assert_eq!(authority.is_control_ready(control), Ok(false));
        }
        for fact in [&first, &next, &other, &other_next] {
            assert!(!authority.is_confirmed(fact.id()));
        }
        let caller = alice.caller(kernel);
        assert!(matches!(
            kernel.open_file_read(
                &caller,
                resource_core::FileReadRequest {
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
        assert!(matches!(
            kernel.open_read(&caller, DOMAIN, RESOURCE, &[]),
            Err(RuleError::WaitingSeal)
        ));
        assert_eq!((reads.get(), commits.get()), before_io);
        assert_eq!(*repository.records.borrow(), records);
        assert_eq!(
            session.finish_domain(DOMAIN, controls[0], &first_index, &mut entropy),
            Err(IntentError::Rule(RuleError::MissingFact(other.id())))
        );
        for (control, index) in [(controls[1], &absence_index), (controls[2], &last_index)] {
            assert_eq!(
                session.finish_domain(DOMAIN, control, index, &mut entropy),
                Err(IntentError::Rule(RuleError::WaitingSeal))
            );
        }
        assert_eq!(entropy.calls, 0);
        assert_eq!((reads.get(), commits.get()), before_io);
        assert_eq!(*repository.records.borrow(), records);
        assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);

        let index = support::imports::index();
        for (invalid, expected) in [
            (vec![], RuleError::WaitingSeal),
            (proofs[..1].to_vec(), RuleError::StaleGeneration),
            (
                vec![proofs[0].clone(), proofs[2].clone()],
                RuleError::NonClosedSeal,
            ),
            (
                vec![(controls[2], last_index.prove(OTHER_RESOURCE))],
                RuleError::WrongScope,
            ),
        ] {
            let before = (objects.reads.get(), objects.recoveries);
            assert!(matches!(
                session.open_file_range(&mut objects, &caller, resource_core::FileReadRequest {
                    target: target(), version: next.id(), proofs: &invalid,
                }, &index, 0..binary.len() as u64),
                Err(IntentError::Rule(error)) if error == expected
            ));
            assert_eq!((objects.reads.get(), objects.recoveries), before);
        }
        let request = resource_core::FileReadRequest {
            target: target(),
            version: next.id(),
            proofs: &proofs,
        };
        let object_reads = objects.reads.get();
        let mut stream = session
            .open_file_range(
                &mut objects,
                &caller,
                request,
                &index,
                0..binary.len() as u64,
            )
            .unwrap();
        assert!(
            matches!(session.read_file_range(&objects, &caller, &mut stream), Ok(FileReadStep::Progress(id)) if id == root_object.id())
        );
        let FileReadStep::Fragment(fragment) = session
            .read_file_range(&objects, &caller, &mut stream)
            .unwrap()
        else {
            panic!("expected authenticated first chunk")
        };
        assert_eq!(fragment.offset(), 0);
        let mut output = fragment.as_bytes().to_vec();
        let protected = session
            .suspend_file_range(&objects, &caller, stream, &mut Entropy(0x90))
            .unwrap()
            .to_canonical_bytes();
        // Only the private authenticated checkpoint remembers the frontier.
        // Neither proofs nor the old runtime qualification survive reopening.
        objects.inner.bytes.borrow_mut().remove(&root_object.id());
        if cold {
            session = ResourceSession::open(
                session.into_repository(),
                STORE,
                store_key(),
                &mut Entropy(0x91),
            )
            .unwrap();
            let before = objects.recoveries;
            assert!(matches!(
                session.resume_file_range(
                    &mut objects,
                    &caller,
                    FileReadCheckpoint::from_canonical_bytes(&protected).unwrap(),
                    &proofs,
                    &index
                ),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            ));
            assert_eq!(objects.recoveries, before);
        }
        let caller = alice.caller(session.kernel().unwrap());
        let before = (objects.reads.get(), objects.recoveries);
        assert!(matches!(
            session.resume_file_range(
                &mut objects,
                &caller,
                FileReadCheckpoint::from_canonical_bytes(&protected).unwrap(),
                &[],
                &index
            ),
            Err(IntentError::Rule(RuleError::WaitingSeal))
        ));
        assert_eq!((objects.reads.get(), objects.recoveries), before);
        let mut stream = session
            .resume_file_range(
                &mut objects,
                &caller,
                FileReadCheckpoint::from_canonical_bytes(&protected).unwrap(),
                &proofs,
                &index,
            )
            .unwrap();
        loop {
            match session
                .read_file_range(&objects, &caller, &mut stream)
                .unwrap()
            {
                FileReadStep::Fragment(fragment) => {
                    assert_eq!(fragment.offset(), output.len() as u64);
                    output.extend_from_slice(fragment.as_bytes());
                }
                FileReadStep::Complete => break,
                FileReadStep::Progress(_) => panic!("resuming must not re-read the consumed root"),
            }
        }
        assert_eq!(output, binary);
        session
            .finish_file_range(&objects, &caller, stream)
            .unwrap();
        assert_eq!(objects.reads.get() - object_reads, 4);
        objects
            .inner
            .bytes
            .borrow_mut()
            .insert(root_object.id(), root_object.clone());
        let mut stream = session
            .open_file_range(&mut objects, &caller, request, &index, 0..1)
            .unwrap();
        // Session recovery does not revive a partial-read capability or lease.
        session.recover(&mut Entropy(0x92)).unwrap();
        let before = objects.reads.get();
        let caller = alice.caller(session.kernel().unwrap());
        assert!(matches!(
            session.read_file_range(&objects, &caller, &mut stream),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        ));
        assert_eq!(objects.reads.get(), before);
        assert_eq!(*repository.records.borrow(), records);
        assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
    }
}
