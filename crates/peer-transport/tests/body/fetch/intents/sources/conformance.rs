use std::collections::BTreeSet;

use super::*;

struct World {
    _endpoints: [TransportEndpoint; 3],
    _watchers: Vec<tokio::task::JoinHandle<()>>,
    _senders: [Session; 2],
    _remote: [DeviceConnection; 2],
    receiver: Session,
    actors: [Actor; 3],
    sources: [Arc<DeviceConnection>; 2],
    trace: u64,
    runtime: tokio::runtime::Runtime,
}

impl World {
    fn new() -> Self {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let (endpoints, actors, senders, receiver, remote, sources, watchers) =
            runtime.block_on(deadline(async {
                let endpoints = [
                    TransportEndpoint::bind(builder()).await.unwrap(),
                    TransportEndpoint::bind(builder()).await.unwrap(),
                    TransportEndpoint::bind(builder()).await.unwrap(),
                ];
                let actors = [
                    Actor::new(10, endpoints[0].id()),
                    Actor::new(30, endpoints[1].id()),
                    Actor::new(50, endpoints[2].id()),
                ];
                let (a, _) = setup(TestRepository::default(), &actors, 0, true);
                let (receiver, _) = setup(TestRepository::default(), &actors, 1, true);
                let (c, _) = setup(TestRepository::default(), &actors, 2, true);
                let senders = [a, c];
                let mut remote = Vec::new();
                let mut sources = Vec::new();
                let mut watchers = Vec::new();
                for (position, actor) in [0, 2].into_iter().enumerate() {
                    let (out, incoming) = tokio::join!(
                        endpoints[actor].connect(endpoints[1].addr()),
                        endpoints[1].accept(),
                    );
                    let (a, wa) = out.unwrap();
                    let (b, wb) = incoming.unwrap().unwrap();
                    watchers.extend([tokio::spawn(wa), tokio::spawn(wb)]);
                    let [a, b] = authenticate_peers(
                        [a, b],
                        [&actors[actor], &actors[1]],
                        [
                            senders[position].kernel().unwrap(),
                            receiver.kernel().unwrap(),
                        ],
                    )
                    .await;
                    remote.push(a);
                    sources.push(Arc::new(b));
                }
                (
                    endpoints,
                    actors,
                    senders,
                    receiver,
                    remote.try_into().ok().unwrap(),
                    sources.try_into().ok().unwrap(),
                    watchers,
                )
            }));
        Self {
            runtime,
            _endpoints: endpoints,
            _watchers: watchers,
            _senders: senders,
            _remote: remote,
            receiver,
            actors,
            sources,
            trace: 0,
        }
    }

    fn check(&mut self, trace: &[crate::trace_replay::Step<8>]) {
        // Reuse expensive TLS/identity fixtures across independent traces.
        // Fresh task IDs plus terminal cleanup reconstruct an empty FIFO;
        // previous historical wishes never re-enter the pending index.
        self.runtime.block_on(tokio::task::yield_now());
        let ids: [FileFetchId; 2] = std::array::from_fn(|task| {
            let mut bytes = [0xc1; 32];
            bytes[0] = u8::try_from(task).unwrap();
            bytes[1..9].copy_from_slice(&self.trace.to_le_bytes());
            FileFetchId::from_bytes(bytes)
        });
        self.trace = self.trace.checked_add(1).unwrap();
        let handle = local(&self.receiver, &self.actors[1]);
        let mut schedule = FileFetchSchedule::new(&handle, DeviceSourceQueue::new());
        let mut present = BTreeSet::new();
        let mut result = -1;
        let mut task_value = -1;
        let mut source_value = -1;
        for (position, step) in trace.iter().enumerate() {
            let [action, item, extra, other] = step.event;
            assert_eq!((extra, other), (0, 0));
            if position == 0 {
                assert_eq!(step.event, [0, 0, 0, 0]);
            } else {
                assert!((1..=5).contains(&action));
                assert!((0..if action == 5 { 1 } else { 2 }).contains(&item));
                let item = usize::try_from(item).unwrap();
                task_value = -1;
                source_value = -1;
                result = match action {
                    1 => {
                        request(
                            &mut self.receiver,
                            &handle,
                            ids[item],
                            &scope(
                                FactId::from_object_id(ObjectId::from_bytes([0xb1; 32])),
                                ReplicaBodySelection::Full,
                            ),
                        );
                        1
                    }
                    2 => match self.receiver.cancel_file_fetch(
                        &handle,
                        ids[item],
                        &mut Entropy(0x7c),
                    ) {
                        Ok(_) => 1,
                        Err(IntentError::UnknownFileFetch) => 0,
                        Err(error) => panic!("unexpected cancellation: {error:?}"),
                    },
                    3 => {
                        let inserted = schedule
                            .insert(self.receiver.kernel().unwrap(), self.sources[item].clone())
                            .unwrap();
                        if inserted {
                            assert!(present.insert(item));
                        }
                        i64::from(inserted)
                    }
                    4 => {
                        let removed = schedule.remove(&self.sources[item]);
                        if removed {
                            assert!(present.remove(&item));
                        }
                        i64::from(removed)
                    }
                    5 => match schedule.next(&mut self.receiver).unwrap() {
                        Some(turn) => {
                            task_value =
                                i64::try_from(ids.iter().position(|id| *id == turn.id).unwrap())
                                    .unwrap();
                            source_value = i64::try_from(
                                self.sources
                                    .iter()
                                    .position(|source| Arc::ptr_eq(source, &turn.connection))
                                    .unwrap(),
                            )
                            .unwrap();
                            1
                        }
                        None => 0,
                    },
                    _ => unreachable!(),
                };
            }
            let phases: [i64; 2] =
                ids.map(|id| match self.receiver.file_fetch_status(&handle, id) {
                    Ok(status) => match status.phase {
                        FileFetchPhase::Pending => 1,
                        FileFetchPhase::Cancelled => 2,
                        FileFetchPhase::Acquired => panic!("selection acquired a wish"),
                    },
                    Err(IntentError::UnknownFileFetch) => 0,
                    Err(error) => panic!("unexpected status: {error:?}"),
                });
            assert_eq!(
                [
                    phases[0],
                    phases[1],
                    i64::try_from(self.receiver.pending_file_fetch_count(&handle).unwrap())
                        .unwrap(),
                    i64::try_from(present.len()).unwrap(),
                    result,
                    task_value,
                    source_value,
                    0,
                ],
                step.observation,
                "fetch-sources mismatch at line {}",
                step.line
            );
        }
        // Probe the finite adapter from every model-reached state. A first
        // scan may resume a partial source; the next complete scan must cover
        // the entire stable pending/source product without spinning forever.
        let final_state = trace.last().unwrap().observation;
        let expected: BTreeSet<_> = ids
            .iter()
            .enumerate()
            .filter(|(task, _)| final_state[*task] == 1)
            .flat_map(|(_, id)| present.iter().map(move |source| (*id, *source)))
            .collect();
        let mut seen = BTreeSet::new();
        for _ in 0..2 {
            let mut scan = schedule.scan();
            let bound = ids.len() * present.len();
            let mut exhausted = false;
            for step in 0..=bound {
                let Some(turn) = scan.next(&mut self.receiver).unwrap() else {
                    exhausted = true;
                    break;
                };
                assert!(step < bound, "finite source scan exceeded the model bound");
                let source = self
                    .sources
                    .iter()
                    .position(|source| Arc::ptr_eq(source, &turn.connection))
                    .unwrap();
                assert!(expected.contains(&(turn.id, source)));
                seen.insert((turn.id, source));
            }
            assert!(exhausted);
            assert!(scan.next(&mut self.receiver).unwrap().is_none());
        }
        assert_eq!(seen, expected);
        assert_eq!(
            i64::try_from(self.receiver.pending_file_fetch_count(&handle).unwrap()).unwrap(),
            final_state[2]
        );
        // Perturb each reached state inside one borrowed scan. Source edits
        // are excluded by the borrow; wish arrival/cancellation is legal.
        // This is an implementation probe, not an extension of the TLC graph.
        let mut pending: [bool; 2] = std::array::from_fn(|task| final_state[task] == 1);
        let mut scan = schedule.scan();
        let already_exhausted = scan.next(&mut self.receiver).unwrap().is_none();
        for (task, id) in ids.iter().enumerate() {
            if final_state[task] == 0 {
                request(
                    &mut self.receiver,
                    &handle,
                    *id,
                    &scope(
                        FactId::from_object_id(ObjectId::from_bytes([0xb1; 32])),
                        ReplicaBodySelection::Full,
                    ),
                );
                pending[task] = true;
            }
        }
        let cancelled = usize::from(self.trace & 1 != 0);
        if pending[cancelled] {
            self.receiver
                .cancel_file_fetch(&handle, ids[cancelled], &mut Entropy(0x7c))
                .unwrap();
            pending[cancelled] = false;
        }
        let bound = ids.len() * present.len();
        let mut exhausted = false;
        for step in 0..=bound {
            let Some(turn) = scan.next(&mut self.receiver).unwrap() else {
                exhausted = true;
                break;
            };
            assert!(!already_exhausted, "arrival revived an exhausted scan");
            assert!(step < bound, "wish changes extended a scan indefinitely");
            let task = ids.iter().position(|id| *id == turn.id).unwrap();
            assert!(pending[task], "scan selected a cancelled wish");
        }
        assert!(exhausted);
        assert!(scan.next(&mut self.receiver).unwrap().is_none());
        drop(scan);
        for id in ids {
            match self
                .receiver
                .cancel_file_fetch(&handle, id, &mut Entropy(0x7c))
            {
                Ok(_) | Err(IntentError::UnknownFileFetch) => {}
                Err(error) => panic!("trace cleanup failed: {error:?}"),
            }
        }
        assert_eq!(self.receiver.pending_file_fetch_count(&handle).unwrap(), 0);
    }
}

#[test]
#[ignore = "requires TLC source graph; run node verification/fetch-sources/check.mjs through mise"]
fn replays_tlc_fetch_sources_graph() {
    let path = std::env::var_os("NOOSALT_FETCH_SOURCES_TRACES").expect("missing source graph");
    let counts = crate::trace_replay::replay(path, World::new, World::check);
    assert!(counts.traces > 1 && counts.transitions > 0);
    println!(
        "Replayed {} TLC traces and {} fetch-sources transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
