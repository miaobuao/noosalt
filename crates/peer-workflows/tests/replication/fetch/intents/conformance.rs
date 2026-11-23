use super::*;

fn fixtures() -> Fixtures {
    let mut fixtures = Fixtures::new();
    let mut receiver = Receiver::new(&fixtures);
    cache(
        &mut receiver.session,
        &mut receiver.objects,
        &fixtures.bodies[0],
        &mut Entropy(0xc0),
    );
    fixtures.base = receiver.repository.clone();
    fixtures
}

struct Replay<'a> {
    receiver: Receiver,
    round: Option<FileFetchRound<'a>>,
    wish: FileFetchIntent,
    result: i64,
    value: i64,
}

fn phase(phase: FileFetchPhase) -> i64 {
    match phase {
        FileFetchPhase::Pending => 1,
        FileFetchPhase::Acquired => 2,
        FileFetchPhase::Cancelled => 3,
    }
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

impl<'a> Replay<'a> {
    fn new(fixtures: &'a Fixtures, scenario: i64) -> Self {
        let receiver = Receiver::new(fixtures);
        for object in std::iter::once(&fixtures.bodies[0].root).chain(&fixtures.bodies[0].chunks) {
            receiver
                .objects
                .inner
                .inner
                .bytes
                .borrow_mut()
                .insert(object.id(), object.clone());
        }
        Self {
            receiver,
            round: None,
            wish: intent(
                fixtures,
                0,
                if scenario == 0 {
                    ReplicaBodySelection::Full
                } else {
                    ReplicaBodySelection::Range(1..1)
                },
            ),
            result: -1,
            value: -1,
        }
    }

    fn observation(&mut self, fixtures: &Fixtures) -> [i64; 8] {
        let handle = local(&self.receiver.session, &fixtures.actors[1]);
        let status = match self.receiver.session.file_fetch_status(&handle, FETCH) {
            Ok(status) => {
                assert_eq!(status.intent, self.wish);
                phase(status.phase)
            }
            Err(IntentError::UnknownFileFetch) => 0,
            Err(error) => panic!("unexpected task observation failure: {error:?}"),
        };
        let collectible = self
            .receiver
            .session
            .plan_collection(&selected(&fixtures.bodies[0]))
            .unwrap()
            .objects()
            .len();
        [
            status,
            i64::try_from(
                self.receiver
                    .session
                    .pending_file_fetches(&handle)
                    .unwrap()
                    .count(),
            )
            .unwrap(),
            i64::try_from(self.receiver.session.file_fetches(&handle).unwrap().count()).unwrap(),
            i64::try_from(collectible).unwrap(),
            i64::try_from(self.receiver.audit.commits.get()).unwrap(),
            self.result,
            self.value,
            self.round.as_ref().map_or(-1, |round| {
                i64::from(
                    self.receiver
                        .session
                        .check_replica_body_round(
                            &self.receiver.objects,
                            &self.receiver.connection,
                            round.round(),
                        )
                        .is_ok(),
                )
            }),
        ]
    }

    fn status_result(&mut self, result: Result<FileFetchStatus, IntentError>) {
        match result {
            Ok(status) => {
                self.result = 1;
                self.value = phase(status.phase);
            }
            Err(
                IntentError::UnknownFileFetch
                | IntentError::InvalidFileFetch
                | IntentError::FileFetchConflict
                | IntentError::Rule(RuleError::StaleGeneration)
                | IntentError::Object(ObjectError::IncompleteValidation),
            ) => {
                self.result = 0;
                self.value = -1;
            }
            Err(error) => panic!("unexpected task outcome: {error:?}"),
        }
    }

    fn apply(&mut self, fixtures: &'a Fixtures, event: [i64; 4]) {
        let [action, argument, extra, other] = event;
        assert_eq!((argument, extra, other), (0, 0, 0));
        let handle = local(&self.receiver.session, &fixtures.actors[1]);
        let before = (
            self.receiver.audit.reads.get(),
            self.receiver.audit.commits.get(),
            self.receiver.objects.inner.reads.get(),
            self.receiver.objects.inner.recoveries,
        );
        let control = self.receiver.session.kernel().unwrap().control_checkpoint();
        let mut entropy = CountingEntropy {
            inner: Entropy(0xc0),
            calls: 0,
        };
        self.value = -1;
        match action {
            1 | 2 => {
                let mut wish = self.wish.clone();
                if action == 2 {
                    wish.version = fixtures.versions[1];
                }
                let result =
                    self.receiver
                        .session
                        .request_file_fetch(&handle, FETCH, wish, &mut entropy);
                self.status_result(result);
            }
            3 => {
                assert!(self.round.is_none());
                let intake = self.receiver.intake_at(fixtures, 0);
                match self.receiver.session.begin_file_fetch(
                    &mut self.receiver.objects,
                    &handle,
                    FETCH,
                    intake,
                    &self.receiver.connection,
                    &fixtures.key,
                ) {
                    Ok(round) => {
                        self.round = Some(round);
                        self.result = 1;
                    }
                    Err(IntentError::UnknownFileFetch | IntentError::InvalidFileFetch) => {
                        self.result = 0
                    }
                    Err(error) => panic!("unexpected begin outcome: {error:?}"),
                }
            }
            4 => loop {
                match self
                    .receiver
                    .advance(self.round.as_mut().unwrap().round_mut(), &mut NoEntropy)
                {
                    Ok(ReplicaBodyFetchStep::Retained(_)) => {}
                    Ok(ReplicaBodyFetchStep::Complete) => {
                        self.result = 1;
                        break;
                    }
                    Err(IntentError::Rule(RuleError::StaleGeneration)) => {
                        self.result = 0;
                        break;
                    }
                    outcome => panic!("cached body replay unexpectedly needs input: {outcome:?}"),
                }
            },
            5 => {
                let round = self.round.take().unwrap();
                let result = finish(&mut self.receiver, &handle, round, &mut entropy);
                self.status_result(result);
            }
            6 => {
                let result = self
                    .receiver
                    .session
                    .cancel_file_fetch(&handle, FETCH, &mut entropy);
                self.status_result(result);
            }
            7 => {
                drop(self.round.take().unwrap());
                self.result = 1;
            }
            8 => {
                self.receiver.session.recover(&mut Entropy(0xf5)).unwrap();
                self.receiver.reconnect(fixtures);
                self.result = 1;
            }
            _ => panic!("unknown file-fetch action"),
        }
        assert_eq!(
            self.receiver.session.kernel().unwrap().control_checkpoint(),
            control
        );
        if action != 8 && self.receiver.audit.commits.get() == before.1 {
            assert_eq!(entropy.calls, 0, "nonwriting task action consumed entropy");
        }
        if ![3, 4, 8].contains(&action) {
            assert_eq!(
                (
                    self.receiver.objects.inner.reads.get(),
                    self.receiver.objects.inner.recoveries
                ),
                (before.2, before.3),
                "workflow action performed object IO"
            );
            if self.receiver.audit.commits.get() == before.1 {
                assert_eq!(
                    self.receiver.audit.reads.get(),
                    before.0,
                    "retry/rejection performed material IO"
                );
            }
        }
    }
}

#[test]
#[ignore = "requires TLC workflow graph; run node verification/file-fetch/check.mjs through mise"]
fn replays_tlc_file_fetch_graph() {
    let path = std::env::var_os("NOOSALT_FILE_FETCH_TRACES").expect("missing file-fetch graph");
    let counts = trace_replay::replay::<_, 8>(path, fixtures, |fixtures, trace| {
        let mut replay = Replay::new(fixtures, trace[0].event[1]);
        for (index, step) in trace.iter().enumerate() {
            if index == 0 {
                assert_eq!(step.event, [0, trace[0].event[1], 0, 0]);
            } else {
                replay.apply(fixtures, step.event);
            }
            assert_eq!(
                replay.observation(fixtures),
                step.observation,
                "file-fetch mismatch at line {}",
                step.line
            );
        }
    });
    assert!(counts.traces > 1 && counts.transitions > 0);
    println!(
        "Replayed {} TLC traces and {} file-fetch transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
