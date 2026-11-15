use resource_core::ReplicaView;
use resource_core::files::{DirectoryChange, ResourceFact, ResourceMetadata};
use resource_service::{
    ReplicaInventoryInput, ReplicaInventoryStep, ReplicaMetadataSource, ReplicaMetadataStep,
};
use resource_types::codec::WireValue;
use resource_types::inventory::InventoryPrefix;
use resource_types::replication::{ReplicaMetadataRequest, ReplicaMetadataResponse};

use super::*;

pub(super) fn open(
    session: &ResourceSession<impl Repository>,
    link: &Link,
    target: ResourceRef,
    kind: ResourceKind,
) -> ReplicaMetadataSource {
    let view: ReplicaView = session
        .kernel()
        .unwrap()
        .open_replica_view(&link.1, &link.0, target, &[])
        .unwrap();
    session
        .open_replica_metadata_source(view, &link.0, kind)
        .unwrap()
}

pub(super) fn exchange(
    session: &ResourceSession<impl Repository>,
    source: &ReplicaMetadataSource,
    connection: &AuthenticatedConnection,
    request: ReplicaMetadataRequest,
) -> ReplicaMetadataResponse {
    let request =
        ReplicaMetadataRequest::from_canonical_bytes(&request.to_canonical_bytes()).unwrap();
    let response = session
        .reply_replica_metadata(source, connection, request)
        .unwrap();
    ReplicaMetadataResponse::from_canonical_bytes(&response.to_canonical_bytes()).unwrap()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn encoded_source_replies_drive_the_existing_inventory_and_durable_metadata_receivers() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let (mut receiver, mut sender, repository, _) =
        sessions(&alice, &bob, |inner| AuditedRepository {
            inner,
            audit: audit.clone(),
        });
    let mut facts = Vec::new();
    for ordinal in 1..=3 {
        let parents = facts
            .last()
            .map(|fact: &SignedResourceFact| fact.id())
            .into_iter()
            .collect();
        let fact = file(sender.kernel().unwrap(), &alice, parents, ordinal);
        sender
            .retain_history_candidate(fact.original(), &mut Entropy(0x70))
            .unwrap();
        facts.push(fact.original().clone());
    }
    let (out, incoming) = connect(
        sender.kernel().unwrap(),
        &bob,
        receiver.kernel().unwrap(),
        &alice,
    );
    let before = (
        audit.reads.get(),
        audit.commits.get(),
        repository.records.borrow().clone(),
    );
    let checkpoint = sender.kernel().unwrap().control_checkpoint();
    let source = open(&sender, &out, target(), ResourceKind::File);
    assert_eq!(source.target(), target());
    assert_eq!(source.kind(), ResourceKind::File);
    let ReplicaMetadataResponse::Commitment(commitment) =
        exchange(&sender, &source, &out.0, ReplicaMetadataRequest::Commitment)
    else {
        panic!("lost inventory claim")
    };
    let kernel = receiver.kernel().unwrap();
    let view = kernel
        .open_replica_view(&incoming.1, &incoming.0, target(), &[])
        .unwrap();
    let local = kernel
        .open_replica_inventory_snapshot(&view, &incoming.0, ResourceKind::File)
        .unwrap();
    let mut inventory = receiver
        .begin_replica_inventory(local, &incoming.0, commitment)
        .unwrap();
    while let ReplicaInventoryStep::Probe(prefix) = receiver
        .advance_replica_inventory(&mut inventory, &incoming.0)
        .unwrap()
    {
        let ReplicaMetadataResponse::Probe(proof) = exchange(
            &sender,
            &source,
            &out.0,
            ReplicaMetadataRequest::Probe(prefix),
        ) else {
            panic!("lost inventory proof")
        };
        assert_eq!(
            receiver.supply_replica_inventory(&mut inventory, &incoming.0, prefix, &proof),
            Ok(ReplicaInventoryInput::Expanded)
        );
    }
    let missing = receiver
        .replica_inventory_difference(&inventory, &incoming.0)
        .unwrap()
        .unwrap()
        .clone();
    assert_eq!(
        missing,
        CanonicalSet::new(facts.iter().map(SignedResourceFact::id).collect())
    );
    let intake = receiver
        .kernel()
        .unwrap()
        .open_replica_intake(&incoming.1, &incoming.0, target())
        .unwrap();
    let mut round = receiver
        .begin_replica_metadata(intake, &incoming.0, &missing)
        .unwrap();
    loop {
        match receiver
            .advance_replica_metadata(&mut round, &incoming.0, &mut Entropy(0x71))
            .unwrap()
        {
            ReplicaMetadataStep::Fetch(id) => {
                let ReplicaMetadataResponse::Fact(original) =
                    exchange(&sender, &source, &out.0, ReplicaMetadataRequest::Fact(id))
                else {
                    panic!("lost requested original")
                };
                assert_eq!(original.id(), id);
                assert_eq!(
                    *original,
                    *facts.iter().find(|fact| fact.id() == id).unwrap()
                );
                let _input = receiver
                    .supply_replica_metadata(
                        &mut round,
                        &incoming.0,
                        id,
                        &original,
                        &mut Entropy(0x72),
                    )
                    .unwrap();
            }
            ReplicaMetadataStep::Retained(_) => {}
            ReplicaMetadataStep::Complete => break,
        }
    }
    assert_eq!(
        receiver.kernel().unwrap().retained_fact_count(),
        facts.len() as u64
    );
    assert_eq!(sender.kernel().unwrap().control_checkpoint(), checkpoint);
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
fn fixed_sources_hide_later_private_foreign_and_unknown_originals_behind_one_response() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let audit = Audit::default();
    let (receiver, mut sender, _, _) = sessions(&alice, &bob, |inner| AuditedRepository {
        inner,
        audit: audit.clone(),
    });
    let root = file(sender.kernel().unwrap(), &alice, vec![], 1);
    sender
        .retain_history_candidate(root.original(), &mut Entropy(0x70))
        .unwrap();
    let (out, _) = connect(
        sender.kernel().unwrap(),
        &bob,
        receiver.kernel().unwrap(),
        &alice,
    );
    let source = open(&sender, &out, target(), ResourceKind::File);
    let claim = exchange(&sender, &source, &out.0, ReplicaMetadataRequest::Commitment);
    let later = file(sender.kernel().unwrap(), &alice, vec![root.id()], 2);
    sender
        .retain_history_candidate(later.original(), &mut Entropy(0x71))
        .unwrap();
    let private = file(sender.kernel().unwrap(), &alice, vec![later.id()], 3);
    let directory_target = ResourceRef {
        resource: ResourceId::from_bytes([0xfd; 32]),
        ..target()
    };
    let directory = seal_fact(
        sender.kernel().unwrap(),
        &alice,
        ResourceFact {
            domain: DOMAIN,
            resource: directory_target.resource,
            profile: PROFILE,
            author: alice.reference(sender.kernel().unwrap()),
            policy: sender
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .current_control()
                .unwrap(),
            parents: CanonicalSet::new(vec![]),
            metadata: ResourceMetadata::Directory(DirectoryChange::Initialize),
        },
    );
    sender
        .retain_history_candidate(directory.original(), &mut Entropy(0x72))
        .unwrap();
    let before = (audit.reads.get(), audit.commits.get());
    for id in [
        later.id(),
        private.id(),
        directory.id(),
        FactId::from_object_id(ObjectId::from_bytes([0xff; 32])),
    ] {
        assert_eq!(
            exchange(&sender, &source, &out.0, ReplicaMetadataRequest::Fact(id)),
            ReplicaMetadataResponse::Unavailable
        );
    }
    assert_eq!(
        exchange(&sender, &source, &out.0, ReplicaMetadataRequest::Commitment),
        claim
    );
    let fresh = open(&sender, &out, target(), ResourceKind::File);
    assert_eq!(
        exchange(
            &sender,
            &fresh,
            &out.0,
            ReplicaMetadataRequest::Fact(later.id())
        ),
        ReplicaMetadataResponse::Fact(Box::new(later.original().clone()))
    );
    let directory_source = open(&sender, &out, directory_target, ResourceKind::Directory);
    assert_eq!(
        exchange(
            &sender,
            &directory_source,
            &out.0,
            ReplicaMetadataRequest::Fact(directory.id())
        ),
        ReplicaMetadataResponse::Fact(Box::new(directory.original().clone()))
    );
    assert_eq!(
        exchange(
            &sender,
            &directory_source,
            &out.0,
            ReplicaMetadataRequest::Fact(root.id())
        ),
        ReplicaMetadataResponse::Unavailable
    );
    let view = sender
        .kernel()
        .unwrap()
        .open_replica_view(&out.1, &out.0, directory_target, &[])
        .unwrap();
    assert!(matches!(
        sender.open_replica_metadata_source(view, &out.0, ResourceKind::File),
        Err(IntentError::Rule(RuleError::NotAuthorized))
    ));
    assert_eq!((audit.reads.get(), audit.commits.get()), before);
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn every_command_rejects_stale_sources_without_io_or_revival_by_new_sessions() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for mode in 0..9 {
        let audit = Audit::default();
        let (receiver, mut sender, _, manager) =
            sessions(&alice, &bob, |inner| AuditedRepository {
                inner,
                audit: audit.clone(),
            });
        let root = file(sender.kernel().unwrap(), &alice, vec![], 1);
        sender
            .retain_history_candidate(root.original(), &mut Entropy(0x70))
            .unwrap();
        let (out, _) = connect(
            sender.kernel().unwrap(),
            &bob,
            receiver.kernel().unwrap(),
            &alice,
        );
        let source = open(&sender, &out, target(), ResourceKind::File);
        let wrong = AuthenticatedConnection::new(
            bob.genesis.device.endpoint,
            alice.genesis.device.endpoint,
            SessionRole::Initiator,
        );
        let requests = [
            ReplicaMetadataRequest::Commitment,
            ReplicaMetadataRequest::Probe(InventoryPrefix::root()),
            ReplicaMetadataRequest::Fact(root.id()),
            ReplicaMetadataRequest::Fact(FactId::from_object_id(ObjectId::from_bytes([0xff; 32]))),
        ];
        for request in requests {
            assert_eq!(
                sender.reply_replica_metadata(&source, &wrong, request),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            );
            assert_eq!(
                receiver.reply_replica_metadata(&source, &out.0, request),
                Err(IntentError::Rule(RuleError::StaleGeneration))
            );
        }
        let (mut connection, mut device) = (Some(out.0), Some(out.1));
        match mode {
            0 => device.as_mut().unwrap().close(),
            1 => {
                device.take();
            }
            2 => connection.as_mut().unwrap().close(),
            3 => {
                connection.take();
            }
            4 => sender.recover(&mut Entropy(0x73)).unwrap(),
            5 => {
                sender.lock().unwrap();
            }
            6 => set_member_ready(
                &mut sender,
                &alice,
                &manager,
                bob.subject.user,
                None,
                vec![],
                0x74,
            ),
            7 => {
                let conflict = file(sender.kernel().unwrap(), &alice, vec![], 2);
                sender
                    .retain_history_candidate(conflict.original(), &mut Entropy(0x75))
                    .unwrap();
            }
            8 => drop(connection.as_ref().unwrap().close_on_drop()),
            _ => unreachable!(),
        }
        let before = (audit.reads.get(), audit.commits.get());
        for request in requests {
            let result = sender.reply_replica_metadata(
                &source,
                connection.as_ref().unwrap_or(&wrong),
                request,
            );
            let expected = if mode == 5 {
                RuleError::Locked
            } else {
                RuleError::StaleGeneration
            };
            assert_eq!(
                result,
                Err(IntentError::Rule(expected)),
                "stale mode {mode}"
            );
        }
        assert_eq!((audit.reads.get(), audit.commits.get()), before);
        if matches!(mode, 0..=4 | 8) {
            let (fresh, _) = connect(
                sender.kernel().unwrap(),
                &bob,
                receiver.kernel().unwrap(),
                &alice,
            );
            for request in requests {
                assert_eq!(
                    sender.reply_replica_metadata(&source, &fresh.0, request),
                    Err(IntentError::Rule(RuleError::StaleGeneration))
                );
            }
            let current = open(&sender, &fresh, target(), ResourceKind::File);
            assert_eq!(
                exchange(
                    &sender,
                    &current,
                    &fresh.0,
                    ReplicaMetadataRequest::Fact(root.id())
                ),
                ReplicaMetadataResponse::Fact(Box::new(root.original().clone()))
            );
        }
        assert_eq!((audit.reads.get(), audit.commits.get()), before);
    }
}
