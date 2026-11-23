use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Waker};

use super::*;

fn invalidated(wait: &mut replica_kernel::ReplicaInvalidated) -> bool {
    Pin::new(wait)
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_ready()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn rejected_opening_never_reads_objects_or_leaves_an_unowned_lease() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut sender, audit, repository, _) = sender(&alice, &bob);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x71);
    let key = index();
    let body = body(&[b"private"], &mut entropy);
    let fact = retain(
        &mut sender,
        &alice,
        vec![],
        body.content.clone(),
        &mut entropy,
    );
    let link = link(&sender, &alice, &bob);
    let generation = sender.retention().unwrap().generation();
    assert!(
        matches!(open(&mut sender, &mut objects, &link, fact.id(), &key), Err(IntentError::Retention(RetentionError::MissingObject(id))) if id == body.root.id())
    );
    assert_eq!(sender.retention().unwrap().generation(), generation);
    cache(&mut sender, &mut objects, &body, &mut entropy);
    let before = (
        audit.reads.get(),
        audit.commits.get(),
        repository.records.borrow().clone(),
    );
    let recoveries = objects.recoveries;
    let generation = sender.retention().unwrap().generation();
    let unknown = FactId::from_object_id(ObjectId::from_bytes([0xff; 32]));
    assert!(matches!(
        open(&mut sender, &mut objects, &link, unknown, &key),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    ));
    for wrong in [
        DomainIndexKey::from_bytes(DOMAIN, [0x32; 32]),
        DomainIndexKey::from_bytes(AccessDomainId::from_bytes([0xfe; 32]), [0x31; 32]),
    ] {
        assert!(matches!(
            open(&mut sender, &mut objects, &link, fact.id(), &wrong),
            Err(IntentError::Rule(RuleError::Crypto(_)))
        ));
    }
    objects.inner.namespace = Some(LocalStoreId::from_bytes([0xff; 32]));
    assert!(matches!(
        open(&mut sender, &mut objects, &link, fact.id(), &key),
        Err(IntentError::InvalidStore)
    ));
    objects.inner.namespace = None;
    assert_eq!(objects.recoveries, recoveries);
    objects.inner.fault.set(Some(Fault::RecoveryBarrier));
    assert!(matches!(
        open(&mut sender, &mut objects, &link, fact.id(), &key),
        Err(IntentError::Repository(RepositoryError::Unavailable))
    ));
    assert_eq!(sender.retention().unwrap().generation(), generation);
    assert_eq!(objects.reads.get(), 0);
    assert_eq!(
        (
            audit.reads.get(),
            audit.commits.get(),
            repository.records.borrow().clone()
        ),
        before
    );
    assert_eq!(
        sender
            .retention()
            .unwrap()
            .evaluate(&selected(&body))
            .unwrap()
            .objects()
            .len(),
        2
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn closing_or_dropping_a_connection_or_session_cannot_be_repaired_by_reauthentication() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut sender, _, _, _) = sender(&alice, &bob);
    let mut objects = CountObjects::default();
    let mut entropy = Entropy(0x71);
    let key = index();
    let body = body(&[], &mut entropy);
    cache(&mut sender, &mut objects, &body, &mut entropy);
    let fact = retain(
        &mut sender,
        &alice,
        vec![],
        body.content.clone(),
        &mut entropy,
    );
    for mode in 0..4 {
        let link = link(&sender, &alice, &bob);
        let mut pending = open(&mut sender, &mut objects, &link, fact.id(), &key).unwrap();
        let mut completed = open(&mut sender, &mut objects, &link, fact.id(), &key).unwrap();
        drain(&sender, &objects, &link.0, &mut completed);
        let mut waits = [pending.invalidated(), completed.invalidated()];
        assert!(!waits.iter_mut().any(invalidated));
        let (connection, session) = link;
        let mut connection = Some(connection);
        let mut session = Some(session);
        let wrong = AuthenticatedConnection::new(
            alice.genesis.device.endpoint,
            bob.genesis.device.endpoint,
            SessionRole::Initiator,
        );
        assert_eq!(
            sender.read_replica_body(&objects, &wrong, &mut pending, ReplicaBodyRequest::Next),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        match mode {
            0 => session.as_mut().unwrap().close(),
            1 => {
                session.take();
            }
            2 => connection.as_mut().unwrap().close(),
            _ => {
                connection.take();
            }
        }
        assert!(waits.iter_mut().all(invalidated));
        let reads = objects.reads.get();
        if let Some(connection) = &connection {
            for stream in [&mut pending, &mut completed] {
                assert_eq!(
                    sender.read_replica_body(
                        &objects,
                        connection,
                        stream,
                        ReplicaBodyRequest::Next
                    ),
                    Err(IntentError::Rule(RuleError::StaleGeneration))
                );
            }
        }
        let fresh = self::link(&sender, &alice, &bob);
        for stream in [&mut pending, &mut completed] {
            assert_eq!(
                sender.read_replica_body(&objects, &fresh.0, stream, ReplicaBodyRequest::Next),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            );
        }
        assert_eq!(
            sender.finish_replica_body(&objects, &fresh.0, completed),
            Err(IntentError::Rule(RuleError::StaleGeneration))
        );
        sender.cancel_replica_body(pending).unwrap();
        assert_eq!(objects.reads.get(), reads);
        let mut stream = open(&mut sender, &mut objects, &fresh, fact.id(), &key).unwrap();
        assert_eq!(
            drain(&sender, &objects, &fresh.0, &mut stream),
            vec![body.root.clone()]
        );
        sender
            .finish_replica_body(&objects, &fresh.0, stream)
            .unwrap();
        assert_eq!(
            sender
                .retention()
                .unwrap()
                .evaluate(&selected(&body))
                .unwrap()
                .objects()
                .len(),
            1
        );
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn namespace_authority_genesis_identity_lock_and_kernel_changes_fence_even_complete_streams() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for change in 0..6 {
        let (mut sender, _, _, manager) = sender(&alice, &bob);
        let mut objects = CountObjects::default();
        let mut entropy = Entropy(0x71);
        let key = index();
        let body = body(&[b"private"], &mut entropy);
        cache(&mut sender, &mut objects, &body, &mut entropy);
        let fact = retain(
            &mut sender,
            &alice,
            vec![],
            body.content.clone(),
            &mut entropy,
        );
        let link = link(&sender, &alice, &bob);
        let mut pending = open(&mut sender, &mut objects, &link, fact.id(), &key).unwrap();
        let mut completed = open(&mut sender, &mut objects, &link, fact.id(), &key).unwrap();
        drain(&sender, &objects, &link.0, &mut completed);
        let mut waits = [pending.invalidated(), completed.invalidated()];
        assert!(!waits.iter_mut().any(invalidated));
        objects.inner.namespace = Some(LocalStoreId::from_bytes([0xff; 32]));
        for stream in [&mut pending, &mut completed] {
            assert_eq!(
                sender.read_replica_body(&objects, &link.0, stream, ReplicaBodyRequest::Next),
                Err(IntentError::InvalidStore)
            );
        }
        objects.inner.namespace = None;
        assert!(!waits.iter_mut().any(invalidated));
        match change {
            0 => sender.lock().unwrap(),
            1 => sender.recover(&mut entropy).unwrap(),
            2 => {
                let record = domain_record(
                    sender.kernel().unwrap(),
                    &alice,
                    &manager,
                    DomainChange::SetMember {
                        user: bob.subject.user,
                        role: None,
                    },
                    vec![fact.id()],
                    0x91,
                );
                // Observation alone must fence output before completion.
                sender
                    .apply_control(
                        ControlTransition::ObserveDomain(Box::new(record)),
                        &mut entropy,
                    )
                    .unwrap();
            }
            3 => {
                let competing = self::body(&[b"competing genesis"], &mut entropy);
                retain(&mut sender, &alice, vec![], competing.content, &mut entropy);
            }
            4 => {
                let device = DeviceSigningKey::generate(&mut entropy).unwrap();
                let record = user_record(
                    &bob,
                    bob.genesis.id(),
                    DeviceChanges {
                        enroll: vec![
                            replica_kernel::identity::DeviceRegistration::sign(
                                bob.subject.user,
                                EndpointId::from_bytes([0x92; 32]),
                                [0x93; 32],
                                &device,
                            )
                            .unwrap(),
                        ],
                        retire: CanonicalSet::new(vec![]),
                        next_manager: None,
                    },
                    0x94,
                );
                sender
                    .apply_control(
                        ControlTransition::ObserveUser(Box::new(record)),
                        &mut entropy,
                    )
                    .unwrap();
            }
            _ => {
                let mut foreign = self::sender(&alice, &bob).0;
                assert_eq!(
                    foreign.read_replica_body(
                        &objects,
                        &link.0,
                        &mut pending,
                        ReplicaBodyRequest::Next
                    ),
                    Err(IntentError::Rule(RuleError::StaleGeneration))
                );
                assert_eq!(
                    foreign.finish_replica_body(&objects, &link.0, completed),
                    Err(IntentError::Rule(RuleError::StaleGeneration))
                );
                assert_eq!(
                    sender.read_replica_body(
                        &objects,
                        &link.0,
                        &mut pending,
                        ReplicaBodyRequest::Next
                    ),
                    Ok(ReplicaBodyStep::Object(body.root.clone()))
                );
                sender.cancel_replica_body(pending).unwrap();
                assert!(!waits.iter_mut().any(invalidated));
                // Consuming in the wrong host cannot release the original lease.
                assert_eq!(
                    sender
                        .retention()
                        .unwrap()
                        .evaluate(&selected(&body))
                        .unwrap()
                        .objects()
                        .len(),
                    0
                );
                sender.recover(&mut entropy).unwrap();
                continue;
            }
        }
        assert!(waits.iter_mut().all(invalidated));
        let reads = objects.reads.get();
        for stream in [&mut pending, &mut completed] {
            assert!(matches!(
                sender.read_replica_body(&objects, &link.0, stream, ReplicaBodyRequest::Next),
                Err(IntentError::Rule(
                    RuleError::Locked | RuleError::StaleGeneration
                ))
            ));
        }
        assert!(matches!(
            sender.finish_replica_body(&objects, &link.0, completed),
            Err(IntentError::Rule(
                RuleError::Locked | RuleError::StaleGeneration
            ))
        ));
        if let Err(_err) = sender.cancel_replica_body(pending) {}
        assert_eq!(objects.reads.get(), reads);
        if change == 0 {
            sender.unlock(alice.subject, &alice.device).unwrap();
        }
        assert_eq!(
            sender
                .retention()
                .unwrap()
                .evaluate(&selected(&body))
                .unwrap()
                .objects()
                .len(),
            2
        );
    }
}

#[derive(Default)]
struct CallbackObjects {
    inner: CountObjects,
    on_read: ReadCallback,
    on_recover: ReadCallback,
}

impl ObjectRepository for CallbackObjects {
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
        self.inner.publish(object)
    }
    fn remove(&mut self, id: ObjectId) -> Result<(), RepositoryError> {
        self.inner.remove(id)
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn object_io_and_recovery_callbacks_cannot_return_late_ciphertext_or_create_a_lease() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (mut sender, _, _, _) = sender(&alice, &bob);
    let mut objects = CallbackObjects::default();
    let mut entropy = Entropy(0x71);
    let key = index();
    let body = body(&[b"private"], &mut entropy);
    cache(&mut sender, &mut objects, &body, &mut entropy);
    let fact = retain(
        &mut sender,
        &alice,
        vec![],
        body.content.clone(),
        &mut entropy,
    );
    for recovery in [false, true] {
        for io_error in [false, true] {
            for transport in [false, true] {
                let (connection, session) = link(&sender, &alice, &bob);
                let view = sender
                    .kernel()
                    .unwrap()
                    .open_replica_view(&session, &connection, target(), &[])
                    .unwrap();
                let session = Rc::new(RefCell::new(Some(session)));
                let close = if transport {
                    let guard = connection.close_on_drop();
                    Box::new(move || drop(guard)) as Box<dyn FnOnce()>
                } else {
                    let session = Rc::clone(&session);
                    Box::new(move || {
                        session.borrow_mut().take();
                    }) as Box<dyn FnOnce()>
                };
                let generation = sender.retention().unwrap().generation();
                if recovery {
                    *objects.on_recover.borrow_mut() = Some(close);
                    if io_error {
                        objects.inner.inner.fault.set(Some(Fault::RecoveryBarrier));
                    }
                    assert!(matches!(
                        sender.open_replica_body(
                            &mut objects,
                            view,
                            &connection,
                            fact.id(),
                            &key,
                            ReplicaBodySelection::Full
                        ),
                        Err(IntentError::Rule(RuleError::StaleGeneration))
                    ));
                    assert_eq!(sender.retention().unwrap().generation(), generation);
                } else {
                    let mut stream = sender
                        .open_replica_body(
                            &mut objects,
                            view,
                            &connection,
                            fact.id(),
                            &key,
                            ReplicaBodySelection::Full,
                        )
                        .unwrap();
                    *objects.on_read.borrow_mut() = Some(close);
                    if io_error {
                        objects
                            .inner
                            .read_error
                            .set(Some(RepositoryError::Unavailable));
                    }
                    let reads = objects.inner.reads.get();
                    assert_eq!(
                        sender.read_replica_body(
                            &objects,
                            &connection,
                            &mut stream,
                            ReplicaBodyRequest::Next
                        ),
                        Err(IntentError::Rule(RuleError::StaleGeneration))
                    );
                    assert_eq!(objects.inner.reads.get(), reads + 1);
                    assert_eq!(
                        sender.read_replica_body(
                            &objects,
                            &connection,
                            &mut stream,
                            ReplicaBodyRequest::Next
                        ),
                        Err(IntentError::Rule(RuleError::StaleGeneration))
                    );
                    assert_eq!(objects.inner.reads.get(), reads + 1);
                    assert_eq!(
                        sender.finish_replica_body(&objects, &connection, stream),
                        Err(IntentError::Rule(RuleError::StaleGeneration))
                    );
                }
                assert_eq!(session.borrow().is_none(), !transport);
                assert_eq!(
                    sender
                        .retention()
                        .unwrap()
                        .evaluate(&selected(&body))
                        .unwrap()
                        .objects()
                        .len(),
                    2
                );
            }
        }
    }
}
