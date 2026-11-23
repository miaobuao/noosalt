use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Waker};

use peer_workflows::{
    FileContentRef, FileReadStep, ReplicaBodyFetchStep, ReplicaBodyInput, ReplicaBodyRound,
    ReplicaBodyStep,
};
use protocol_crypto::DomainIndexKey;
use protocol_types::cipher::CipherObjectV1;
use protocol_types::codec::WireValue;
use protocol_types::replication::ReplicaBodyRequest;
use replica_kernel::ReplicaInvalidated;
use replica_kernel::objects::ObjectError;
use replica_kernel::repository::ObjectRepository;
use replica_kernel::retention::{ObjectState, RetentionError};

use super::file_body::{Body, body, cache, retain, selected};
use super::*;
use support::imports::index;
use support::objects::CountObjects;

#[cfg(not(target_arch = "wasm32"))]
#[path = "fetch/conformance.rs"]
mod conformance;
#[path = "fetch/demands.rs"]
mod demands;
#[cfg(target_os = "linux")]
#[path = "fetch/durable.rs"]
mod durable;
#[path = "fetch/intents.rs"]
mod intents;
#[path = "fetch/positions.rs"]
mod positions;
#[path = "fetch/ranges.rs"]
mod ranges;
#[cfg(not(target_arch = "wasm32"))]
#[path = "fetch/source_conformance.rs"]
mod source_conformance;

fn is_invalidated(wait: &mut ReplicaInvalidated) -> bool {
    Pin::new(wait)
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_ready()
}

fn range_body(entropy: &mut Entropy) -> Body {
    use replica_kernel::objects::{
        ChunkDescriptor, MIN_MANIFEST_ENTRIES, ManifestNode, ManifestPosition, seal_chunk,
        seal_manifest,
    };
    let mut children = Vec::new();
    let mut chunks = Vec::new();
    for part in [&b"selected\0\xff"[..], &b"unavailable sibling"[..]] {
        let chunk = seal_chunk(&index(), part, entropy).unwrap();
        let descriptor = zeroize::Zeroizing::new(chunk.descriptor.to_canonical_bytes());
        let child = seal_manifest(
            DOMAIN,
            &ManifestNode::Leaf(
                (0..MIN_MANIFEST_ENTRIES)
                    .map(|_| ChunkDescriptor::from_canonical_bytes(&descriptor).unwrap())
                    .collect(),
            ),
            ManifestPosition::Child,
            entropy,
        )
        .unwrap();
        children.push(child.descriptor);
        chunks.push(child.object);
        chunks.push(chunk.object);
    }
    let root = seal_manifest(
        DOMAIN,
        &ManifestNode::Branch(children),
        ManifestPosition::Root,
        entropy,
    )
    .unwrap();
    Body {
        content: FileContentRef::new(root.descriptor).unwrap(),
        root: root.object,
        chunks,
    }
}

struct Fixtures {
    actors: [Actor; 2],
    sender: Session,
    base: TestRepository,
    bodies: [Body; 3],
    versions: [FactId; 3],
    key: DomainIndexKey,
    manager: ManagementSigningKey,
}

impl Fixtures {
    fn new() -> Self {
        let actors = [Actor::new(10), Actor::new(30)];
        let (mut sender, receiver, _, manager) = sessions(&actors[0], &actors[1], |inner| inner);
        drop(receiver);
        let mut entropy = Entropy(0x71);
        let bodies = [
            body(&[b"private\0\xff"], &mut entropy),
            body(&[], &mut entropy),
            range_body(&mut entropy),
        ];
        let first = retain(
            &mut sender,
            &actors[0],
            vec![],
            bodies[0].content.clone(),
            &mut entropy,
        );
        let second = retain(
            &mut sender,
            &actors[0],
            vec![first.id()],
            bodies[1].content.clone(),
            &mut entropy,
        );
        let third = retain(
            &mut sender,
            &actors[0],
            vec![second.id()],
            bodies[2].content.clone(),
            &mut entropy,
        );
        let (sender, base) = snapshot(sender);
        Self {
            actors,
            sender,
            base,
            bodies,
            versions: [first.id(), second.id(), third.id()],
            key: index(),
            manager,
        }
    }

    fn copy_base(&self) -> TestRepository {
        TestRepository {
            records: Rc::new(RefCell::new(self.base.records.borrow().clone())),
        }
    }

    fn object(&self, empty: bool, id: ObjectId) -> &CipherObjectV1 {
        let body = &self.bodies[usize::from(empty)];
        std::iter::once(&body.root)
            .chain(&body.chunks)
            .find(|object| object.id() == id)
            .unwrap()
    }
}

#[derive(Default)]
struct BodyObjects {
    inner: CountObjects,
    on_read: ReadCallback,
    on_recover: ReadCallback,
    on_publish: ReadCallback,
}

impl ObjectRepository for BodyObjects {
    fn store_id(&self) -> LocalStoreId {
        self.inner.store_id()
    }
    fn recover(&mut self) -> Result<(), RepositoryError> {
        let result = self.inner.recover();
        if let Some(callback) = self.on_recover.borrow_mut().take() {
            callback();
        }
        result
    }
    fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
        let result = self.inner.read(id);
        if let Some(callback) = self.on_read.borrow_mut().take() {
            callback();
        }
        result
    }
    fn publish(&mut self, object: &CipherObjectV1) -> Result<ObjectId, RepositoryError> {
        let result = self.inner.publish(object);
        if let Some(callback) = self.on_publish.borrow_mut().take() {
            callback();
        }
        result
    }
    fn remove(&mut self, id: ObjectId) -> Result<(), RepositoryError> {
        self.inner.remove(id)
    }
}

type ReceivingSession = ResourceSession<AuditedRepository<FaultRepository>>;

struct Receiver {
    session: ReceivingSession,
    repository: TestRepository,
    audit: Audit,
    fault: Rc<Cell<Option<Fault>>>,
    connection: AuthenticatedConnection,
    device: Rc<RefCell<DeviceSession>>,
    source: Link,
    objects: BodyObjects,
}

impl Receiver {
    fn new(fixtures: &Fixtures) -> Self {
        let repository = fixtures.copy_base();
        let audit = Audit::default();
        let fault = Rc::new(Cell::new(None));
        let session = ResourceSession::open(
            AuditedRepository {
                inner: FaultRepository {
                    inner: repository.clone(),
                    fault: fault.clone(),
                },
                audit: audit.clone(),
            },
            STORE,
            store_key(),
            &mut Entropy(0xf4),
        )
        .unwrap();
        let (source, (connection, device)) = connect(
            fixtures.sender.kernel().unwrap(),
            &fixtures.actors[0],
            session.kernel().unwrap(),
            &fixtures.actors[1],
        );
        audit.reads.set(0);
        audit.commits.set(0);
        Self {
            session,
            repository,
            audit,
            fault,
            connection,
            device: Rc::new(RefCell::new(device)),
            source,
            objects: BodyObjects::default(),
        }
    }

    fn reconnect(&mut self, fixtures: &Fixtures) {
        let (source, (connection, device)) = connect(
            fixtures.sender.kernel().unwrap(),
            &fixtures.actors[0],
            self.session.kernel().unwrap(),
            &fixtures.actors[1],
        );
        self.source = source;
        self.connection = connection;
        self.device = Rc::new(RefCell::new(device));
    }

    fn intake(&self, fixtures: &Fixtures, empty: bool) -> replica_kernel::ReplicaFileIntake {
        self.intake_at(fixtures, usize::from(empty))
    }

    fn intake_at(&self, fixtures: &Fixtures, version: usize) -> replica_kernel::ReplicaFileIntake {
        let kernel = self.session.kernel().unwrap();
        let intake = kernel
            .open_replica_intake(&self.device.borrow(), &self.connection, target())
            .unwrap();
        kernel
            .open_replica_file_intake(intake, &self.connection, fixtures.versions[version], &[])
            .unwrap()
    }

    fn round<'a>(&mut self, fixtures: &'a Fixtures, empty: bool) -> ReplicaBodyRound<'a> {
        self.selected_round(fixtures, usize::from(empty), ReplicaBodySelection::Full)
    }

    fn selected_round<'a>(
        &mut self,
        fixtures: &'a Fixtures,
        version: usize,
        selection: ReplicaBodySelection,
    ) -> ReplicaBodyRound<'a> {
        let intake = self.intake_at(fixtures, version);
        self.session
            .begin_replica_body(
                &mut self.objects,
                intake,
                &self.connection,
                &fixtures.key,
                selection,
            )
            .unwrap()
    }

    fn advance(
        &mut self,
        round: &mut ReplicaBodyRound<'_>,
        entropy: &mut impl EntropySource,
    ) -> Result<ReplicaBodyFetchStep, IntentError> {
        self.session
            .advance_replica_body(&mut self.objects, &self.connection, round, entropy)
    }

    fn supply(
        &self,
        round: &mut ReplicaBodyRound<'_>,
        id: ObjectId,
        object: &CipherObjectV1,
    ) -> Result<ReplicaBodyInput, IntentError> {
        self.session
            .supply_replica_body(&self.connection, round, id, object.clone())
    }

    fn close_callback(&self) -> Box<dyn FnOnce()> {
        let device = Rc::clone(&self.device);
        Box::new(move || device.borrow_mut().close())
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn qualified_ciphertext_stream_reaches_durable_cache_without_making_a_saved_original() {
    let mut fixtures = Fixtures::new();
    let mut source_objects = CountObjects::default();
    let mut entropy = Entropy(0xa0);
    cache(
        &mut fixtures.sender,
        &mut source_objects,
        &fixtures.bodies[0],
        &mut entropy,
    );
    let mut receiver = Receiver::new(&fixtures);
    let source_view = fixtures
        .sender
        .kernel()
        .unwrap()
        .open_replica_view(&receiver.source.1, &receiver.source.0, target(), &[])
        .unwrap();
    let mut source = fixtures
        .sender
        .open_replica_body(
            &mut source_objects,
            source_view,
            &receiver.source.0,
            fixtures.versions[0],
            &fixtures.key,
            ReplicaBodySelection::Full,
        )
        .unwrap();
    let mut round = receiver.round(&fixtures, false);
    assert_eq!(round.target(), target());
    assert_eq!(round.version(), fixtures.versions[0]);
    let checkpoint = receiver.session.kernel().unwrap().control_checkpoint();
    let mut received = Vec::new();
    loop {
        match receiver.advance(&mut round, &mut NoEntropy).unwrap() {
            ReplicaBodyFetchStep::Fetch(id) => {
                let ReplicaBodyStep::Object(object) = fixtures
                    .sender
                    .read_replica_body(
                        &source_objects,
                        &receiver.source.0,
                        &mut source,
                        ReplicaBodyRequest::Next,
                    )
                    .unwrap()
                else {
                    panic!("sender completed early")
                };
                assert_eq!(object.id(), id);
                assert_eq!(&object, fixtures.object(false, id));
                let commits = receiver.audit.commits.get();
                assert_eq!(
                    receiver.supply(&mut round, id, &object),
                    Ok(ReplicaBodyInput::WaitingPublication)
                );
                assert_eq!(
                    receiver.supply(&mut round, id, &object),
                    Ok(ReplicaBodyInput::WaitingPublication)
                );
                assert_eq!(receiver.audit.commits.get(), commits);
                assert_eq!(
                    receiver.advance(&mut round, &mut entropy),
                    Ok(ReplicaBodyFetchStep::Retained(id))
                );
                assert_eq!(
                    receiver.supply(&mut round, id, &object),
                    Ok(ReplicaBodyInput::Retained)
                );
                assert_eq!(receiver.audit.commits.get(), commits + 1);
                received.push(object);
            }
            ReplicaBodyFetchStep::Complete => break,
            other => panic!("unexpected fetch step: {other:?}"),
        }
    }
    assert_eq!(
        received,
        std::iter::once(fixtures.bodies[0].root.clone())
            .chain(fixtures.bodies[0].chunks.clone())
            .collect::<Vec<_>>()
    );
    assert_eq!(receiver.audit.reads.get(), 0);
    assert_eq!(
        receiver.session.kernel().unwrap().control_checkpoint(),
        checkpoint
    );
    assert_eq!(
        receiver
            .session
            .retention()
            .unwrap()
            .evaluate(&selected(&fixtures.bodies[0]))
            .unwrap()
            .objects()
            .len(),
        0
    );
    assert_eq!(
        fixtures.sender.read_replica_body(
            &source_objects,
            &receiver.source.0,
            &mut source,
            ReplicaBodyRequest::Next
        ),
        Ok(ReplicaBodyStep::Complete)
    );
    receiver
        .session
        .finish_replica_body_fetch(&receiver.objects, &receiver.connection, round)
        .unwrap();
    fixtures
        .sender
        .finish_replica_body(&source_objects, &receiver.source.0, source)
        .unwrap();
    assert_eq!(
        receiver
            .session
            .retention()
            .unwrap()
            .evaluate(&selected(&fixtures.bodies[0]))
            .unwrap()
            .objects()
            .len(),
        2
    );
    let caller = fixtures.actors[1].caller(receiver.session.kernel().unwrap());
    let mut read = receiver
        .session
        .open_file_range(
            &mut receiver.objects,
            &caller,
            replica_kernel::FileReadRequest {
                target: target(),
                version: fixtures.versions[0],
                proofs: &[],
            },
            &fixtures.key,
            0..fixtures.bodies[0].content.length(),
        )
        .unwrap();
    let mut bytes = Vec::new();
    loop {
        match receiver
            .session
            .read_file_range(&receiver.objects, &caller, &mut read)
            .unwrap()
        {
            FileReadStep::Fragment(fragment) => bytes.extend_from_slice(fragment.as_bytes()),
            FileReadStep::Progress(_) => {}
            FileReadStep::Complete => break,
        }
    }
    assert_eq!(bytes, b"private\0\xff");
    receiver
        .session
        .finish_file_range(&receiver.objects, &caller, read)
        .unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn buffered_last_object_cannot_finish_or_become_a_durable_receipt_by_repetition() {
    let fixtures = Fixtures::new();
    let mut receiver = Receiver::new(&fixtures);
    let mut round = receiver.round(&fixtures, true);
    let root = &fixtures.bodies[1].root;
    assert_eq!(
        receiver.supply(&mut round, root.id(), root),
        Err(IntentError::Rule(RuleError::WrongScope))
    );
    assert_eq!(
        receiver.advance(&mut round, &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Fetch(root.id()))
    );
    for _ in 0..2 {
        assert_eq!(
            receiver.supply(&mut round, root.id(), root),
            Ok(ReplicaBodyInput::WaitingPublication)
        );
    }
    assert_eq!(
        receiver
            .session
            .retention()
            .unwrap()
            .object_state(root.id()),
        ObjectState::Missing
    );
    assert_eq!(receiver.audit.commits.get(), 0);
    assert_eq!(receiver.objects.inner.inner.publications.get(), 0);
    assert_eq!(
        receiver
            .session
            .finish_replica_body_fetch(&receiver.objects, &receiver.connection, round),
        Err(IntentError::Object(ObjectError::IncompleteValidation))
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn publication_and_index_failures_keep_the_pending_original_and_never_acknowledge_uncertainty() {
    let fixtures = Fixtures::new();
    let root = &fixtures.bodies[0].root;
    for fault in 0..4 {
        let mut receiver = Receiver::new(&fixtures);
        let mut round = receiver.round(&fixtures, false);
        assert_eq!(
            receiver.advance(&mut round, &mut NoEntropy),
            Ok(ReplicaBodyFetchStep::Fetch(root.id()))
        );
        assert_eq!(
            receiver.supply(&mut round, root.id(), root),
            Ok(ReplicaBodyInput::WaitingPublication)
        );
        let injected = if fault % 2 == 0 {
            Fault::BeforeCommit
        } else {
            Fault::AfterCommit
        };
        if fault < 2 {
            receiver.objects.inner.inner.fault.set(Some(injected));
        } else {
            receiver.fault.set(Some(injected));
        }
        assert!(matches!(
            receiver.advance(&mut round, &mut Entropy(0xa0)),
            Err(IntentError::Repository(
                RepositoryError::Unavailable | RepositoryError::OutcomeUnknown
            ))
        ));
        let cold = ResourceSession::open(
            TestRepository {
                records: Rc::new(RefCell::new(receiver.repository.records.borrow().clone())),
            },
            STORE,
            store_key(),
            &mut Entropy(0xf6),
        )
        .unwrap();
        assert_eq!(
            cold.retention().unwrap().object_state(root.id()) == ObjectState::Present,
            fault == 3
        );
        assert_eq!(
            receiver
                .objects
                .inner
                .inner
                .bytes
                .borrow()
                .contains_key(&root.id()),
            fault != 0
        );
        if fault < 2 {
            assert_eq!(
                receiver.supply(&mut round, root.id(), root),
                Ok(ReplicaBodyInput::WaitingPublication)
            );
            assert_eq!(
                receiver.advance(&mut round, &mut Entropy(0xb0)),
                Ok(ReplicaBodyFetchStep::Retained(root.id()))
            );
        } else {
            assert!(matches!(
                receiver.advance(&mut round, &mut NoEntropy),
                Err(IntentError::RecoveryRequired)
            ));
            receiver.session.recover(&mut Entropy(0xb0)).unwrap();
            assert_eq!(
                receiver.advance(&mut round, &mut NoEntropy),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            );
            if let Err(_err) = receiver.session.cancel_replica_body_fetch(round) {}
            receiver.reconnect(&fixtures);
            round = receiver.round(&fixtures, false);
            assert_eq!(
                receiver.advance(&mut round, &mut NoEntropy),
                Ok(ReplicaBodyFetchStep::Retained(root.id()))
            );
        }
        assert_eq!(
            receiver.advance(&mut round, &mut NoEntropy),
            Ok(ReplicaBodyFetchStep::Fetch(
                fixtures.bodies[0].chunks[0].id()
            ))
        );
        assert!(matches!(
            receiver
                .session
                .retention()
                .unwrap()
                .evaluate(&selected(&fixtures.bodies[0])),
            Err(RetentionError::IncompleteClosure(_))
        ));
        receiver.session.cancel_replica_body_fetch(round).unwrap();
        assert_eq!(
            receiver
                .session
                .retention()
                .unwrap()
                .evaluate(&CanonicalSet::new(vec![root.id()]))
                .unwrap()
                .objects()
                .len(),
            1
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn revoked_recovery_publication_and_commit_callbacks_never_return_a_retained_receipt() {
    let fixtures = Fixtures::new();
    let root = &fixtures.bodies[1].root;
    for case in 0..6 {
        let callback = case % 3;
        let mut receiver = Receiver::new(&fixtures);
        let mut round = receiver.round(&fixtures, true);
        assert_eq!(
            receiver.advance(&mut round, &mut NoEntropy),
            Ok(ReplicaBodyFetchStep::Fetch(root.id()))
        );
        assert_eq!(
            receiver.supply(&mut round, root.id(), root),
            Ok(ReplicaBodyInput::WaitingPublication)
        );
        let close = Some(if case < 3 {
            receiver.close_callback()
        } else {
            let guard = receiver.connection.close_on_drop();
            Box::new(move || drop(guard)) as Box<dyn FnOnce()>
        });
        match callback {
            0 => *receiver.objects.on_recover.borrow_mut() = close,
            1 => *receiver.objects.on_publish.borrow_mut() = close,
            _ => *receiver.audit.on_commit.borrow_mut() = close,
        }
        let result = if callback < 2 {
            receiver.advance(&mut round, &mut NoEntropy)
        } else {
            receiver.advance(&mut round, &mut Entropy(0xa0))
        };
        assert_eq!(result, Err(IntentError::Rule(RuleError::StaleGeneration)));
        assert_eq!(receiver.audit.commits.get(), usize::from(callback == 2));
        assert_eq!(
            receiver.objects.inner.inner.publications.get(),
            u64::from(callback != 0)
        );
        assert_eq!(
            receiver
                .session
                .retention()
                .unwrap()
                .object_state(root.id())
                == ObjectState::Present,
            callback == 2
        );
        assert_eq!(
            receiver.supply(&mut round, root.id(), root),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        assert_eq!(
            receiver.session.finish_replica_body_fetch(
                &receiver.objects,
                &receiver.connection,
                round
            ),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn cached_and_concurrent_arrivals_skip_network_and_transactions_but_not_authentication() {
    let fixtures = Fixtures::new();
    let body = &fixtures.bodies[0];
    let mut receiver = Receiver::new(&fixtures);
    let mut entropy = Entropy(0xa0);
    receiver
        .session
        .cache_object(&mut receiver.objects, &body.root, &mut entropy)
        .unwrap();
    let mut round = receiver.round(&fixtures, false);
    let commits = receiver.audit.commits.get();
    assert_eq!(
        receiver.advance(&mut round, &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Retained(body.root.id()))
    );
    assert_eq!(
        receiver.advance(&mut round, &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Fetch(body.chunks[0].id()))
    );
    receiver
        .session
        .cache_object(&mut receiver.objects, &body.chunks[0], &mut entropy)
        .unwrap();
    assert_eq!(
        receiver.advance(&mut round, &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Retained(body.chunks[0].id()))
    );
    assert_eq!(
        receiver.advance(&mut round, &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Complete)
    );
    assert_eq!(receiver.audit.commits.get(), commits + 1);
    assert_eq!(receiver.objects.inner.reads.get(), 2);
    assert_eq!(
        receiver.supply(&mut round, body.root.id(), &body.root),
        Err(IntentError::Rule(RuleError::WrongScope))
    );
    assert_eq!(
        receiver.supply(&mut round, body.chunks[0].id(), &body.chunks[0]),
        Ok(ReplicaBodyInput::Retained)
    );
    let close = receiver.close_callback();
    receiver
        .session
        .finish_replica_body_fetch(&receiver.objects, &receiver.connection, round)
        .unwrap();
    let mut round = receiver.round(&fixtures, false);
    *receiver.objects.on_read.borrow_mut() = Some(close);
    assert_eq!(
        receiver.advance(&mut round, &mut NoEntropy),
        Err(IntentError::Rule(RuleError::StaleGeneration))
    );
    assert_eq!(receiver.audit.commits.get(), commits + 1);
    receiver.session.cancel_replica_body_fetch(round).unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn abandoning_an_incomplete_body_releases_only_its_runtime_lease_without_recovery_or_io() {
    let fixtures = Fixtures::new();
    let root = &fixtures.bodies[0].root;
    let mut receiver = Receiver::new(&fixtures);
    let mut round = receiver.round(&fixtures, false);
    assert_eq!(
        receiver.advance(&mut round, &mut NoEntropy),
        Ok(ReplicaBodyFetchStep::Fetch(root.id()))
    );
    assert_eq!(
        receiver.supply(&mut round, root.id(), root),
        Ok(ReplicaBodyInput::WaitingPublication)
    );
    assert_eq!(
        receiver.advance(&mut round, &mut Entropy(0xa0)),
        Ok(ReplicaBodyFetchStep::Retained(root.id()))
    );
    drop(round);
    let candidates = CanonicalSet::new(vec![root.id()]);
    assert!(matches!(
        receiver.session.retention().unwrap().evaluate(&candidates),
        Err(RetentionError::IncompleteClosure(_))
    ));
    let before = (
        receiver.audit.reads.get(),
        receiver.audit.commits.get(),
        receiver.objects.inner.reads.get(),
        receiver.objects.inner.inner.publications.get(),
        receiver.repository.records.borrow().clone(),
        receiver.session.kernel().unwrap().control_checkpoint(),
    );
    assert_eq!(
        receiver
            .session
            .plan_collection(&candidates)
            .unwrap()
            .objects()
            .len(),
        1
    );
    assert_eq!(
        before,
        (
            receiver.audit.reads.get(),
            receiver.audit.commits.get(),
            receiver.objects.inner.reads.get(),
            receiver.objects.inner.inner.publications.get(),
            receiver.repository.records.borrow().clone(),
            receiver.session.kernel().unwrap().control_checkpoint(),
        )
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn pending_and_complete_fetches_recheck_connection_namespace_lock_control_and_binding() {
    let fixtures = Fixtures::new();
    for change in 0..5 {
        let mut receiver = Receiver::new(&fixtures);
        let mut pending = receiver.round(&fixtures, false);
        let root = &fixtures.bodies[0].root;
        assert_eq!(
            receiver.advance(&mut pending, &mut NoEntropy),
            Ok(ReplicaBodyFetchStep::Fetch(root.id()))
        );
        assert_eq!(
            receiver.supply(&mut pending, root.id(), root),
            Ok(ReplicaBodyInput::WaitingPublication)
        );
        let mut complete = receiver.round(&fixtures, true);
        let empty = &fixtures.bodies[1].root;
        assert_eq!(
            receiver.advance(&mut complete, &mut NoEntropy),
            Ok(ReplicaBodyFetchStep::Fetch(empty.id()))
        );
        assert_eq!(
            receiver.supply(&mut complete, empty.id(), empty),
            Ok(ReplicaBodyInput::WaitingPublication)
        );
        assert_eq!(
            receiver.advance(&mut complete, &mut Entropy(0xa0)),
            Ok(ReplicaBodyFetchStep::Retained(empty.id()))
        );
        assert_eq!(
            receiver.advance(&mut complete, &mut NoEntropy),
            Ok(ReplicaBodyFetchStep::Complete)
        );
        let mut invalidated = [pending.invalidated(), complete.invalidated()];
        assert!(!invalidated.iter_mut().any(is_invalidated));
        let wrong = AuthenticatedConnection::new(
            fixtures.actors[1].genesis.device.endpoint,
            fixtures.actors[0].genesis.device.endpoint,
            SessionRole::Responder,
        );
        for round in [&mut pending, &mut complete] {
            assert_eq!(
                receiver.session.advance_replica_body(
                    &mut receiver.objects,
                    &wrong,
                    round,
                    &mut NoEntropy
                ),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            );
        }
        receiver.objects.inner.inner.namespace = Some(LocalStoreId::from_bytes([0xff; 32]));
        for round in [&mut pending, &mut complete] {
            assert_eq!(
                receiver.advance(round, &mut NoEntropy),
                Err(IntentError::InvalidStore)
            );
        }
        receiver.objects.inner.inner.namespace = None;
        assert!(!invalidated.iter_mut().any(is_invalidated));
        match change {
            0 => receiver.session.lock().unwrap(),
            1 => receiver.session.recover(&mut Entropy(0xb0)).unwrap(),
            2 => {
                let record = domain_record(
                    receiver.session.kernel().unwrap(),
                    &fixtures.actors[0],
                    &fixtures.manager,
                    DomainChange::SetMember {
                        user: fixtures.actors[1].subject.user,
                        role: None,
                    },
                    fixtures.versions.to_vec(),
                    0xb1,
                );
                receiver
                    .session
                    .apply_control(
                        ControlTransition::ObserveDomain(Box::new(record)),
                        &mut Entropy(0xb2),
                    )
                    .unwrap();
            }
            3 => {
                retain(
                    &mut receiver.session,
                    &fixtures.actors[0],
                    vec![],
                    fixtures.bodies[1].content.clone(),
                    &mut Entropy(0xb3),
                );
            }
            _ => {
                let mut foreign = Receiver::new(&fixtures);
                for round in [&mut pending, &mut complete] {
                    assert_eq!(
                        foreign.session.advance_replica_body(
                            &mut receiver.objects,
                            &receiver.connection,
                            round,
                            &mut NoEntropy
                        ),
                        Err(IntentError::Rule(RuleError::StaleGeneration))
                    );
                }
                receiver
                    .session
                    .finish_replica_body_fetch(&receiver.objects, &receiver.connection, complete)
                    .unwrap();
                receiver.session.cancel_replica_body_fetch(pending).unwrap();
                assert!(!invalidated.iter_mut().any(is_invalidated));
                continue;
            }
        }
        assert!(invalidated.iter_mut().all(is_invalidated));
        let before = (
            receiver.objects.inner.reads.get(),
            receiver.objects.inner.inner.publications.get(),
            receiver.audit.commits.get(),
        );
        for round in [&mut pending, &mut complete] {
            assert!(matches!(
                receiver.advance(round, &mut NoEntropy),
                Err(IntentError::Rule(
                    RuleError::Locked | RuleError::StaleGeneration
                ))
            ));
        }
        assert!(matches!(
            receiver.supply(&mut pending, root.id(), root),
            Err(IntentError::Rule(
                RuleError::Locked | RuleError::StaleGeneration
            ))
        ));
        assert!(matches!(
            receiver.session.finish_replica_body_fetch(
                &receiver.objects,
                &receiver.connection,
                complete
            ),
            Err(IntentError::Rule(
                RuleError::Locked | RuleError::StaleGeneration
            ))
        ));
        receiver.session.cancel_replica_body_fetch(pending).unwrap();
        assert_eq!(
            (
                receiver.objects.inner.reads.get(),
                receiver.objects.inner.inner.publications.get(),
                receiver.audit.commits.get()
            ),
            before
        );
    }
}
