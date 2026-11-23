// Finite public source-API conformance, not a cryptographic/tree proof or a
// model of network delivery. Every replay step measures actual object IO.
use peer_workflows::ReplicaBodyStream;

use super::*;

struct SourceFixtures {
    state: Fixtures,
    objects: Vec<CipherObjectV1>,
}

impl SourceFixtures {
    fn new() -> Self {
        let mut state = Fixtures::new();
        let mut objects = CountObjects::default();
        for body in &state.bodies {
            cache(&mut state.sender, &mut objects, body, &mut Entropy(0xa0));
        }
        let objects = objects.inner.bytes.borrow().values().cloned().collect();
        let (sender, base) = snapshot(state.sender);
        state.sender = sender;
        state.base = base;
        Self { state, objects }
    }

    fn workload(&self, scenario: usize) -> (usize, ReplicaBodySelection, Vec<&CipherObjectV1>) {
        let bodies = &self.state.bodies;
        let nested = &bodies[2];
        match scenario {
            0 => (
                0,
                ReplicaBodySelection::Full,
                vec![&bodies[0].root, &bodies[0].chunks[0]],
            ),
            1 => (
                2,
                ReplicaBodySelection::Full,
                std::iter::once(&nested.root)
                    .chain(&nested.chunks)
                    .collect(),
            ),
            2 => (
                2,
                ReplicaBodySelection::Range(1..2),
                vec![&nested.root, &nested.chunks[0], &nested.chunks[1]],
            ),
            3 => (
                2,
                ReplicaBodySelection::Range(0..20),
                vec![
                    &nested.root,
                    &nested.chunks[0],
                    &nested.chunks[1],
                    &nested.chunks[1],
                ],
            ),
            4 => (2, ReplicaBodySelection::Range(1..1), vec![]),
            5 => (1, ReplicaBodySelection::Full, vec![&bodies[1].root]),
            _ => panic!("unknown source workload"),
        }
    }
}

struct SourceReplay<'a> {
    source: Receiver,
    stream: ReplicaBodyStream<'a>,
    invalidated: ReplicaInvalidated,
    selected: Vec<&'a CipherObjectV1>,
    position: usize,
    result: i64,
    value: i64,
    reads: i64,
}

impl<'a> SourceReplay<'a> {
    fn new(fixtures: &'a SourceFixtures, scenario: usize) -> Self {
        let (version, selection, selected) = fixtures.workload(scenario);
        let mut source = Receiver::new(&fixtures.state);
        source.objects.inner.inner.bytes.borrow_mut().extend(
            fixtures
                .objects
                .iter()
                .map(|object| (object.id(), object.clone())),
        );
        let view = source
            .session
            .kernel()
            .unwrap()
            .open_replica_view(&source.device.borrow(), &source.connection, target(), &[])
            .unwrap();
        let stream = source
            .session
            .open_replica_body(
                &mut source.objects,
                view,
                &source.connection,
                fixtures.state.versions[version],
                &fixtures.state.key,
                selection,
            )
            .unwrap();
        let invalidated = stream.invalidated();
        source.audit.reads.set(0);
        source.audit.commits.set(0);
        Self {
            source,
            stream,
            invalidated,
            selected,
            position: 0,
            result: -1,
            value: -1,
            reads: 0,
        }
    }

    fn apply(&mut self, event: [i64; 4]) {
        assert_eq!(event[3], 0);
        let before = self.source.objects.inner.reads.get();
        self.value = -1;
        match event[0] {
            1 => {
                let request = match event[1] {
                    -1 => ReplicaBodyRequest::Next,
                    0 | 1 => ReplicaBodyRequest::At {
                        ordinal: event[1] as u64,
                    },
                    6 => ReplicaBodyRequest::At { ordinal: u64::MAX },
                    _ => panic!("unknown source position hint"),
                };
                let next = self.selected.get(self.position).copied();
                match event[2] {
                    0 => {}
                    1 | 2 => {
                        if let Some(object) = next {
                            let mut bytes = self.source.objects.inner.inner.bytes.borrow_mut();
                            if event[2] == 1 {
                                bytes.remove(&object.id());
                            } else {
                                let mut corrupt = object.clone();
                                corrupt.ciphertext[0] ^= 1;
                                bytes.insert(object.id(), corrupt);
                            }
                        }
                    }
                    3 => {
                        *self.source.objects.on_read.borrow_mut() =
                            Some(self.source.close_callback())
                    }
                    _ => panic!("unknown source read fault"),
                }
                self.result = match self.source.session.read_replica_body(
                    &self.source.objects,
                    &self.source.connection,
                    &mut self.stream,
                    request,
                ) {
                    Ok(ReplicaBodyStep::Skipped) => {
                        self.position += 1;
                        1
                    }
                    Ok(ReplicaBodyStep::Object(object)) => {
                        assert_eq!(
                            &object,
                            next.expect("source output outside selected traversal")
                        );
                        self.value = i64::try_from(self.position).unwrap();
                        self.position += 1;
                        2
                    }
                    Ok(ReplicaBodyStep::Complete) => 3,
                    Err(IntentError::Rule(RuleError::WrongScope)) => 4,
                    Err(IntentError::MissingFileObject(id)) => {
                        assert_eq!(id, next.unwrap().id());
                        5
                    }
                    Err(IntentError::Object(_)) => 6,
                    Err(IntentError::Rule(RuleError::StaleGeneration)) => 7,
                    Err(IntentError::InvalidStore) => 8,
                    other => panic!("unexpected source outcome: {other:?}"),
                };
                if let Some(object) = next {
                    self.source
                        .objects
                        .inner
                        .inner
                        .bytes
                        .borrow_mut()
                        .insert(object.id(), object.clone());
                }
                assert!(self.source.objects.on_read.borrow().is_none());
            }
            2 => {
                assert_eq!(&event[1..], &[0, 0, 0]);
                self.source.device.borrow_mut().close();
                self.result = 9;
            }
            3 => {
                assert_eq!(&event[1..], &[0, 0, 0]);
                self.source.objects.inner.inner.namespace =
                    Some(LocalStoreId::from_bytes([0xff; 32]));
                self.result = 9;
            }
            _ => panic!("unknown source replay action"),
        }
        self.reads = i64::try_from(self.source.objects.inner.reads.get() - before).unwrap();
    }

    fn observation(&mut self) -> [i64; 6] {
        assert_eq!(
            (
                self.source.audit.reads.get(),
                self.source.audit.commits.get()
            ),
            (0, 0)
        );
        [
            i64::try_from(self.position).unwrap(),
            i64::from(is_invalidated(&mut self.invalidated)),
            i64::from(self.source.objects.store_id() == STORE),
            self.result,
            self.value,
            self.reads,
        ]
    }
}

#[test]
#[ignore = "requires TLC source graph; run node verification/replica-body/check.mjs through mise"]
fn replays_tlc_replica_source_graph() {
    let path =
        std::env::var_os("NOOSALT_REPLICA_SOURCE_TRACES").expect("missing source trace artifact");
    let counts = trace_replay::replay::<_, 6>(path, SourceFixtures::new, |fixtures, trace| {
        let scenario = usize::try_from(trace[0].event[1]).unwrap();
        let mut replay = SourceReplay::new(fixtures, scenario);
        for (index, step) in trace.iter().enumerate() {
            if index > 0 {
                replay.apply(step.event);
            }
            assert_eq!(
                replay.observation(),
                step.observation,
                "source observation mismatch at line {}",
                step.line
            );
        }
        replay
            .source
            .session
            .cancel_replica_body(replay.stream)
            .unwrap();
    });
    assert!(
        counts.traces > 6 && counts.transitions > 0,
        "empty source replay"
    );
    println!(
        "Replayed {} TLC traces and {} replica-source transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
