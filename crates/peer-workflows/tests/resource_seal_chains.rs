use std::cell::{Cell, RefCell};
use std::rc::Rc;

use peer_workflows::{
    FileContentRef, FileReadCheckpoint, FileReadStep, IntentError, ResourceSession,
};
use protocol_crypto::{EntropySource, EntropyUnavailable, ManagementSigningKey};
use protocol_types::cipher::CipherObjectV1;
use protocol_types::codec::WireValue;
use protocol_types::seal::{HistorySealIndex, ResourceSealProof};
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainProposal, Role};
use replica_kernel::files::{OpenedResourceFact, ResourceMetadata};
use replica_kernel::objects::{ManifestNode, ManifestPosition, seal_chunk, seal_manifest};
use replica_kernel::repository::{
    Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use replica_kernel::{ControlRecord, ControlStatus, ControlTransition, RuleError};

use crate::support;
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

fn assert_chain_preflight_rejections(
    session: &mut ResourceSession<CountRepository>,
    proofs: &[(DomainControlId, ResourceSealProof); 3],
    first: &OpenedResourceFact,
    next: &OpenedResourceFact,
    other: &OpenedResourceFact,
    reads: &Cell<usize>,
    commits: &Cell<usize>,
) {
    let originals = vec![first.original().clone(), next.original().clone()];
    let mut altered = proofs.to_vec();
    altered[2].1.facts = CanonicalSet::new(vec![first.id()]);
    let mut wrong_resource = proofs.to_vec();
    wrong_resource[2].1.resource = OTHER_RESOURCE;
    let mut wrong_domain = originals.clone();
    wrong_domain[0].encrypted.header.context.domain = AccessDomainId::from_bytes([0xa1; 32]);
    let cases = [
        (
            "empty path",
            vec![],
            originals.clone(),
            RuleError::NonClosedSeal,
        ),
        (
            "omitted absence",
            vec![proofs[0].clone(), proofs[2].clone()],
            originals.clone(),
            RuleError::NonClosedSeal,
        ),
        (
            "pending anchor",
            proofs[1..].to_vec(),
            vec![next.original().clone()],
            RuleError::WaitingSeal,
        ),
        (
            "repeated boundary",
            vec![
                proofs[0].clone(),
                proofs[1].clone(),
                proofs[1].clone(),
                proofs[2].clone(),
            ],
            originals.clone(),
            RuleError::NonClosedSeal,
        ),
        (
            "altered last leaf",
            altered,
            vec![first.original().clone()],
            RuleError::NonClosedSeal,
        ),
        (
            "wrong last resource",
            wrong_resource,
            originals.clone(),
            RuleError::WrongScope,
        ),
        (
            "omitted original",
            proofs.to_vec(),
            vec![first.original().clone()],
            RuleError::NonClosedSeal,
        ),
        (
            "duplicate original",
            proofs.to_vec(),
            vec![first.original().clone(), first.original().clone()],
            RuleError::NonClosedSeal,
        ),
        (
            "extra original",
            proofs.to_vec(),
            vec![
                first.original().clone(),
                next.original().clone(),
                other.original().clone(),
            ],
            RuleError::NonClosedSeal,
        ),
        (
            "substituted resource",
            proofs.to_vec(),
            vec![first.original().clone(), other.original().clone()],
            RuleError::WrongScope,
        ),
        (
            "wrong original domain",
            proofs.to_vec(),
            wrong_domain,
            RuleError::WrongScope,
        ),
    ];
    let before_io = (reads.get(), commits.get());
    let checkpoint = session.kernel().unwrap().control_checkpoint();
    let mut entropy = NoEntropy::default();
    for (name, path, originals, expected) in cases {
        assert_eq!(
            session
                .kernel()
                .unwrap()
                .missing_resource_seal_chain_facts(DOMAIN, RESOURCE, &path),
            if path.as_slice() == proofs.as_slice() {
                Ok(CanonicalSet::new(vec![first.id(), next.id()]))
            } else {
                Err(expected.clone())
            },
            "{name}"
        );
        assert_eq!(
            session
                .retain_resource_seal_chain(DOMAIN, RESOURCE, &path, &originals, &mut entropy)
                .unwrap_err(),
            IntentError::Rule(expected),
            "{name}"
        );
        assert_eq!((reads.get(), commits.get()), before_io, "{name}");
        assert_eq!(entropy.calls, 0, "{name}");
    }
    assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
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
    if let ResourceMetadata::File(version) = &mut other_next_body.metadata {
        version.write_policy = None;
    }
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
    if let ResourceMetadata::File(version) = &mut next_body.metadata {
        version.write_policy = None;
    }
    let next = seal_fact(producer.kernel().unwrap(), &alice, next_body);
    let (last_control, last_index) = complete_producer_step(
        &mut producer,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Viewer),
        },
        &[&first, &next],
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
    let boundaries = session
        .kernel()
        .unwrap()
        .authority(DOMAIN)
        .unwrap()
        .seal_boundary_plan(controls[2])
        .unwrap();
    assert_eq!(boundaries.domain(), DOMAIN);
    assert_eq!(boundaries.base(), anchor);
    assert_eq!(boundaries.through(), controls[2]);
    assert_eq!(boundaries.controls(), controls.as_slice());
    assert_chain_preflight_rejections(
        &mut session,
        &proofs,
        &first,
        &next,
        &other,
        &reads,
        &commits,
    );
    let absent = ResourceId::from_bytes([0xff; 32]);
    let absence_path = [
        (controls[0], first_index.prove(absent)),
        (controls[1], absence_index.prove(absent)),
        (controls[2], last_index.prove(absent)),
    ];
    let mut entropy = NoEntropy::default();
    let before_io = (reads.get(), commits.get());
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .missing_resource_seal_chain_facts(DOMAIN, absent, &absence_path),
        Ok(CanonicalSet::new(vec![]))
    );
    let receipt = session
        .retain_resource_seal_chain(DOMAIN, absent, &absence_path, &[], &mut entropy)
        .unwrap();
    assert_eq!(receipt.resource(), absent);
    assert_eq!(receipt.proofs(), absence_path.as_slice());
    assert_eq!(entropy.calls, 0);
    assert_eq!((reads.get(), commits.get()), before_io);
    assert_eq!(session.kernel().unwrap().retained_fact_count(), 0);
    session
        .retain_history_candidate(first.original(), &mut Entropy(0x71))
        .unwrap();
    let before_io = (reads.get(), commits.get());
    assert_eq!(
        session
            .kernel()
            .unwrap()
            .missing_resource_seal_chain_facts(DOMAIN, RESOURCE, &proofs),
        Ok(CanonicalSet::new(vec![next.id()]))
    );
    assert_eq!(
        session
            .retain_resource_seal_chain(DOMAIN, RESOURCE, &proofs, &[], &mut entropy)
            .unwrap_err(),
        IntentError::Rule(RuleError::NonClosedSeal)
    );
    assert_eq!((reads.get(), commits.get()), before_io);
    assert_eq!(entropy.calls, 0);
    session
        .retain_resource_seal_chain(
            DOMAIN,
            RESOURCE,
            &proofs,
            &[next.original().clone()],
            &mut Entropy(0x72),
        )
        .unwrap();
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
        let before_io = (reads.get(), commits.get());
        assert_eq!(
            session
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .seal_boundary_plan(controls[2]),
            Ok(boundaries.clone())
        );
        assert_eq!(
            session
                .kernel()
                .unwrap()
                .missing_resource_seal_chain_facts(DOMAIN, RESOURCE, &proofs),
            Ok(CanonicalSet::new(vec![]))
        );
        let receipt = session
            .retain_resource_seal_chain(DOMAIN, RESOURCE, &proofs, &[], &mut entropy)
            .unwrap();
        assert_eq!(receipt.proofs(), proofs.as_slice());
        assert_eq!(
            session
                .retain_resource_seal_chain(
                    DOMAIN,
                    RESOURCE,
                    &proofs,
                    &[first.original().clone(), first.original().clone()],
                    &mut entropy
                )
                .unwrap_err(),
            IntentError::Rule(RuleError::NonClosedSeal)
        );
        assert_eq!(entropy.calls, 0);
        assert_eq!((reads.get(), commits.get()), before_io);
        assert_eq!(*repository.records.borrow(), records);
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
                session.open_file_range(&mut objects, &caller, replica_kernel::FileReadRequest {
                    target: target(), version: next.id(), proofs: &invalid,
                }, &index, 0..binary.len() as u64),
                Err(IntentError::Rule(error)) if error == expected
            ));
            assert_eq!((objects.reads.get(), objects.recoveries), before);
        }
        let request = replica_kernel::FileReadRequest {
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

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn interrupted_chain_retention_recovers_candidates_without_persisting_a_trusted_prefix() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let producer_repository = TestRepository::default();
    let (mut producer, manager) =
        setup_repository_ready(producer_repository.clone(), &[&alice, &bob], 0xf0);
    let bootstrap = producer_repository.records.borrow().clone();
    let first = file(producer.kernel().unwrap(), &alice, vec![], 1);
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
    let next = file(producer.kernel().unwrap(), &alice, vec![first.id()], 2);
    let (last_control, last_index) = complete_producer_step(
        &mut producer,
        &alice,
        &manager,
        DomainChange::SetMember {
            user: bob.subject.user,
            role: Some(Role::Viewer),
        },
        &[&next],
        0x62,
    );
    let controls = [&first_control, &last_control]
        .map(|record| DomainControlId::from_object_id(record.object_id()));
    let proofs = [
        (controls[0], first_index.prove(RESOURCE)),
        (controls[1], last_index.prove(RESOURCE)),
    ];
    let originals = [first.original().clone(), next.original().clone()];
    for committed in [false, true] {
        let repository = TestRepository {
            records: Rc::new(RefCell::new(bootstrap.clone())),
        };
        let remaining = Rc::new(Cell::new(None));
        let mut session = ResourceSession::open(
            FaultAtRepository {
                inner: repository.clone(),
                remaining: remaining.clone(),
            },
            STORE,
            store_key(),
            &mut Entropy(0x70),
        )
        .unwrap();
        for record in [&first_control, &last_control] {
            session
                .apply_control(
                    ControlTransition::ObserveDomain(Box::new(record.clone())),
                    &mut Entropy(0x71),
                )
                .unwrap();
        }
        let checkpoint = session.kernel().unwrap().control_checkpoint();
        remaining.set(Some((2, committed)));
        assert_eq!(
            session
                .retain_resource_seal_chain(
                    DOMAIN,
                    RESOURCE,
                    &proofs,
                    &originals,
                    &mut Entropy(0x72),
                )
                .unwrap_err(),
            IntentError::Repository(RepositoryError::OutcomeUnknown)
        );
        assert!(matches!(
            session.kernel(),
            Err(IntentError::RecoveryRequired)
        ));
        // A cold process only sees committed candidates, not the in-flight
        // second original or the previous call's metadata-validation prefix.
        let cold =
            ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0x80))
                .unwrap();
        assert_eq!(
            cold.kernel().unwrap().retained_fact_count(),
            1 + u64::from(committed)
        );
        assert_eq!(cold.kernel().unwrap().control_checkpoint(), checkpoint);
        assert_eq!(
            cold.kernel()
                .unwrap()
                .missing_resource_seal_chain_facts(DOMAIN, RESOURCE, &proofs),
            Ok(CanonicalSet::new(if committed {
                vec![]
            } else {
                vec![next.id()]
            }))
        );
        if committed {
            cold.kernel()
                .unwrap()
                .validate_resource_seal_chain(DOMAIN, RESOURCE, &proofs)
                .unwrap();
        } else {
            assert_eq!(
                cold.kernel()
                    .unwrap()
                    .validate_resource_seal_chain(DOMAIN, RESOURCE, &proofs)
                    .unwrap_err(),
                RuleError::MissingFact(next.id())
            );
        }
        assert_chain_pending(&cold, &bob, &controls, &[first.id(), next.id(), other.id()]);
        drop(cold);
        session.recover(&mut Entropy(0x81)).unwrap();
        assert_eq!(session.kernel().unwrap().control_checkpoint(), checkpoint);
        assert_eq!(session.kernel().unwrap().retained_fact_count(), 2);
        let records = repository.records.borrow().clone();
        let mut entropy = NoEntropy::default();
        session
            .retain_resource_seal_chain(DOMAIN, RESOURCE, &proofs, &[], &mut entropy)
            .unwrap();
        assert_eq!(
            session.finish_domain(DOMAIN, controls[0], &first_index, &mut entropy),
            Err(IntentError::Rule(RuleError::MissingFact(other.id())))
        );
        assert_eq!(
            session.finish_domain(DOMAIN, controls[1], &last_index, &mut entropy),
            Err(IntentError::Rule(RuleError::WaitingSeal))
        );
        assert_chain_pending(
            &session,
            &bob,
            &controls,
            &[first.id(), next.id(), other.id()],
        );
        let kernel = session.kernel().unwrap();
        kernel
            .open_read(&alice.caller(kernel), DOMAIN, RESOURCE, &proofs)
            .unwrap();
        assert_eq!(entropy.calls, 0);
        assert_eq!(*repository.records.borrow(), records);
        assert_eq!(kernel.control_checkpoint(), checkpoint);
    }
}

fn assert_chain_pending(
    session: &ResourceSession<impl Repository>,
    member: &Actor,
    controls: &[DomainControlId],
    facts: &[FactId],
) {
    let authority = session.kernel().unwrap().authority(DOMAIN).unwrap();
    assert_eq!(authority.status(), ControlStatus::WaitingSeal);
    assert_eq!(
        authority.can_read(member.subject.user),
        Err(RuleError::NotAuthorized)
    );
    for control in controls {
        assert_eq!(authority.is_control_ready(*control), Ok(false));
    }
    for fact in facts {
        assert!(!authority.is_confirmed(*fact));
    }
}
