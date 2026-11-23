#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]
#![cfg(not(target_arch = "wasm32"))]

use peer_runtime::cursor::{
    EventLog, ObservationBatch, ObserveScope, ProductEvent, RuntimeCursor, SyncCompletion,
    SyncCoordinatorState,
};
use protocol_types::{AccessDomainId, EndpointId};

#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;

fn peer(id: u8) -> EndpointId {
    EndpointId::from_bytes([id; 32])
}

struct Replay {
    scenario: i64,
    log: EventLog,
    reader_all: RuntimeCursor,
    reader_dom: RuntimeCursor,
    match_count: i64,
    coord: SyncCoordinatorState,
    aux: i64,
    last_result: i64,
}

impl Replay {
    fn new(scenario: i64) -> Self {
        Self {
            scenario,
            log: EventLog::with_capacity(2),
            reader_all: RuntimeCursor::START,
            reader_dom: RuntimeCursor::START,
            match_count: 0,
            coord: SyncCoordinatorState::new(),
            aux: 0,
            last_result: -1,
        }
    }

    fn apply(&mut self, event: [i64; 4]) {
        match event[0] {
            1 => {
                let domain = AccessDomainId::from_bytes([u8::try_from(event[1]).unwrap() + 1; 32]);
                self.log.append(ProductEvent::DomainConverged {
                    domain,
                    deferred_seals: Vec::new(),
                });
                self.last_result = 1;
            }
            2 => match self.log.read_since(ObserveScope::All, self.reader_all) {
                ObservationBatch::Events { next_cursor, .. } => {
                    self.reader_all = next_cursor;
                    self.last_result = 1;
                }
                ObservationBatch::Lagged { resumed_at, .. } => {
                    self.reader_all = resumed_at;
                    self.last_result = 2;
                }
            },
            3 => {
                let dom0 = AccessDomainId::from_bytes([1; 32]);
                match self
                    .log
                    .read_since(ObserveScope::Domain(dom0), self.reader_dom)
                {
                    ObservationBatch::Events {
                        events,
                        next_cursor,
                    } => {
                        self.reader_dom = next_cursor;
                        self.match_count = i64::try_from(events.len()).unwrap();
                        self.last_result = 1;
                    }
                    ObservationBatch::Lagged { resumed_at, .. } => {
                        self.reader_dom = resumed_at;
                        self.match_count = 0;
                        self.last_result = 2;
                    }
                }
            }
            4 => {
                let probe = if event[1] == 0 {
                    RuntimeCursor::START
                } else {
                    self.log.latest_cursor().next()
                };
                match self.log.read_since(ObserveScope::All, probe) {
                    ObservationBatch::Events { next_cursor, .. } => {
                        self.aux = i64::try_from(next_cursor.0).unwrap();
                        self.last_result = 1;
                    }
                    ObservationBatch::Lagged { resumed_at, .. } => {
                        self.aux = i64::try_from(resumed_at.0).unwrap();
                        self.last_result = 2;
                    }
                }
            }
            5 => {
                self.last_result = i64::from(
                    self.coord
                        .request_sync(peer(u8::try_from(event[1]).unwrap())),
                );
            }
            6 => {
                if let Some((epoch, chosen)) = self.coord.begin_next_sync() {
                    assert_eq!(epoch, self.coord.epoch());
                    self.aux = i64::from(chosen.as_bytes()[0]) + 1;
                    self.last_result = 1;
                } else {
                    self.last_result = 0;
                }
            }
            7 => {
                let call_epoch = event[2] as u64;
                self.last_result = match self
                    .coord
                    .complete_sync(call_epoch, peer(u8::try_from(event[1]).unwrap()))
                {
                    SyncCompletion::Ignored => 0,
                    SyncCompletion::Completed => 1,
                    SyncCompletion::ReleasedStale => 2,
                };
            }
            8 => {
                self.coord.bump_epoch();
                self.last_result = 1;
            }
            9 => {
                self.coord.retire();
                self.last_result = 1;
            }
            other => panic!("unknown anti-entropy-cursor action: {other}"),
        }
    }

    fn observation(&self) -> [i64; 12] {
        let next_seq = self.log.latest_cursor().0 + 1;
        let log_len = next_seq.saturating_sub(self.log.oldest_retained_cursor());
        let in_flight_mask = i64::from(self.coord.in_flight().contains_key(&peer(0)))
            + 2 * i64::from(self.coord.in_flight().contains_key(&peer(1)));
        let pending_mask = i64::from(self.coord.pending().contains(&peer(0)))
            + 2 * i64::from(self.coord.pending().contains(&peer(1)));
        [
            self.scenario,
            i64::try_from(next_seq).unwrap(),
            i64::try_from(log_len).unwrap(),
            i64::try_from(self.reader_all.0).unwrap(),
            i64::try_from(self.reader_dom.0).unwrap(),
            self.match_count,
            i64::try_from(self.coord.epoch()).unwrap(),
            i64::from(self.coord.is_retired()),
            in_flight_mask,
            pending_mask,
            self.aux,
            self.last_result,
        ]
    }
}

#[test]
#[ignore = "requires TLC workflow graph; run node verification/anti-entropy-cursor/check.mjs through mise"]
fn replays_tlc_anti_entropy_cursor_graph() {
    let path = std::env::var_os("NOOSALT_ANTI_ENTROPY_CURSOR_TRACES")
        .expect("missing anti-entropy-cursor graph");
    let counts = trace_replay::replay::<_, 12>(
        path,
        || (),
        |(), trace| {
            let scenario = trace[0].event[1];
            let mut replay = Replay::new(scenario);
            for (index, step) in trace.iter().enumerate() {
                if index > 0 {
                    replay.apply(step.event);
                }
                assert_eq!(
                    replay.observation(),
                    step.observation,
                    "anti-entropy-cursor mismatch at line {} (scenario {}, event {:?})",
                    step.line,
                    scenario,
                    step.event,
                );
            }
        },
    );
    assert!(counts.traces > 1 && counts.transitions > 0);
    println!(
        "Replayed {} TLC traces and {} anti-entropy-cursor transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
