use super::*;

struct Replay {
    receiver: Receiver,
    result: i64,
    value: i64,
    epoch: i64,
}

struct CountingEntropy {
    inner: Entropy,
    calls: usize,
}

impl EntropySource for CountingEntropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        self.calls += 1;
        self.inner.fill_256_bits(output)
    }
}

impl Replay {
    fn new(fixtures: &Fixtures) -> Self {
        Self {
            receiver: Receiver::new(fixtures),
            result: -1,
            value: -1,
            epoch: 0,
        }
    }

    fn observation(&self, fixtures: &Fixtures) -> [i64; 8] {
        let handle = local(&self.receiver.session, &fixtures.actors[1]);
        let phases: [i64; 3] = std::array::from_fn(|task| {
            match self
                .receiver
                .session
                .file_fetch_status(&handle, id(u8::try_from(task).unwrap()))
            {
                Ok(status) => {
                    assert_eq!(
                        status.intent,
                        intent(fixtures, 0, ReplicaBodySelection::Range(0..0))
                    );
                    match status.phase {
                        FileFetchPhase::Pending => 1,
                        FileFetchPhase::Acquired => 2,
                        FileFetchPhase::Cancelled => 3,
                    }
                }
                Err(IntentError::UnknownFileFetch) => 0,
                Err(error) => panic!("unexpected schedule status: {error:?}"),
            }
        });
        assert_eq!(
            self.receiver.session.file_fetches(&handle).unwrap().count(),
            phases.iter().filter(|phase| **phase != 0).count()
        );
        [
            phases[0],
            phases[1],
            phases[2],
            i64::try_from(
                self.receiver
                    .session
                    .pending_file_fetch_count(&handle)
                    .unwrap(),
            )
            .unwrap(),
            i64::try_from(self.receiver.audit.commits.get()).unwrap(),
            self.result,
            self.value,
            self.epoch,
        ]
    }

    fn apply(&mut self, fixtures: &Fixtures, [action, task, extra, other]: [i64; 4]) {
        assert_eq!((extra, other), (0, 0));
        assert!(if [1, 3, 4].contains(&action) {
            (0..3).contains(&task)
        } else {
            task == 0
        });
        let handle = local(&self.receiver.session, &fixtures.actors[1]);
        let mut changed = self.receiver.session.file_fetch_changed(&handle).unwrap();
        assert!(!super::super::changes::ready(&mut changed));
        let reads = self.receiver.audit.reads.get();
        let commits = self.receiver.audit.commits.get();
        let object_io = (
            self.receiver.objects.inner.reads.get(),
            self.receiver.objects.inner.recoveries,
        );
        let control = self.receiver.session.kernel().unwrap().control_checkpoint();
        let retention = self.receiver.session.retention().unwrap().generation();
        let mut entropy = CountingEntropy {
            inner: Entropy(0xc0),
            calls: 0,
        };
        self.result = 1;
        self.value = task;
        match action {
            1 => {
                self.receiver
                    .session
                    .request_file_fetch(
                        &handle,
                        id(u8::try_from(task).unwrap()),
                        intent(fixtures, 0, ReplicaBodySelection::Range(0..0)),
                        &mut entropy,
                    )
                    .unwrap();
            }
            2 => {
                self.value = self
                    .receiver
                    .session
                    .next_file_fetch(&handle)
                    .unwrap()
                    .map_or(-1, |status| {
                        assert_eq!(status.phase, FileFetchPhase::Pending);
                        (0..3).find(|task| id(*task) == status.id).unwrap() as i64
                    });
            }
            3 => {
                match self.receiver.session.cancel_file_fetch(
                    &handle,
                    id(u8::try_from(task).unwrap()),
                    &mut entropy,
                ) {
                    Ok(_) => {}
                    Err(IntentError::UnknownFileFetch) => self.result = 0,
                    Err(error) => panic!("unexpected schedule cancellation: {error:?}"),
                }
            }
            4 => {
                let intake = self.receiver.intake_at(fixtures, 0);
                let round = self
                    .receiver
                    .session
                    .begin_file_fetch(
                        &mut self.receiver.objects,
                        &handle,
                        id(u8::try_from(task).unwrap()),
                        intake,
                        &self.receiver.connection,
                        &fixtures.key,
                    )
                    .unwrap();
                assert_eq!(
                    finish(&mut self.receiver, &handle, round, &mut entropy)
                        .unwrap()
                        .phase,
                    FileFetchPhase::Acquired
                );
            }
            5 => {
                assert_eq!(self.epoch, 0);
                self.receiver.session.recover(&mut Entropy(0xf5)).unwrap();
                self.receiver.reconnect(fixtures);
                self.epoch = 1;
                self.value = -1;
            }
            _ => panic!("unknown fetch-schedule action"),
        }
        assert_eq!(
            super::super::changes::ready(&mut changed),
            action == 5 || self.receiver.audit.commits.get() != commits,
            "wish notification disagrees with the original transition"
        );
        assert_eq!(
            (
                self.receiver.objects.inner.reads.get(),
                self.receiver.objects.inner.recoveries
            ),
            object_io
        );
        assert_eq!(
            self.receiver.session.kernel().unwrap().control_checkpoint(),
            control
        );
        assert_eq!(
            self.receiver.session.retention().unwrap().generation(),
            retention
        );
        if action != 5 && self.receiver.audit.commits.get() == commits {
            assert_eq!(
                entropy.calls, 0,
                "nonwriting selection action consumed entropy"
            );
            assert_eq!(
                self.receiver.audit.reads.get(),
                reads,
                "nonwriting selection action read material"
            );
        }
    }
}

#[test]
#[ignore = "requires TLC schedule graph; run node verification/fetch-schedule/check.mjs through mise"]
fn replays_tlc_fetch_schedule_graph() {
    let path =
        std::env::var_os("NOOSALT_FETCH_SCHEDULE_TRACES").expect("missing fetch-schedule graph");
    let counts = trace_replay::replay::<_, 8>(path, Fixtures::new, |fixtures, trace| {
        let mut replay = Replay::new(fixtures);
        for (index, step) in trace.iter().enumerate() {
            if index == 0 {
                assert_eq!(step.event, [0, 0, 0, 0]);
            } else {
                replay.apply(fixtures, step.event);
            }
            assert_eq!(
                replay.observation(fixtures),
                step.observation,
                "fetch-schedule mismatch at line {}",
                step.line
            );
        }
    });
    assert!(counts.traces > 1 && counts.transitions > 0);
    println!(
        "Replayed {} TLC traces and {} fetch-schedule transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
