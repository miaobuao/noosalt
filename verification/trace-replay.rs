// Only independent traces run in parallel. Each worker owns its fixtures and
// reconstructs a fresh world for every trace; transitions within a trace stay
// ordered. This does not model internal Rust concurrency or skip prefixes.
use std::io::{BufRead, BufReader};
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::{Arc, Mutex, mpsc};

pub struct Step<const N: usize> {
    pub line: usize,
    pub event: [i64; 4],
    pub observation: [i64; N],
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct Counts {
    pub traces: usize,
    pub transitions: usize,
    pub workers: usize,
}

pub fn replay<C, const N: usize>(
    path: impl AsRef<Path>,
    fixtures: impl Fn() -> C + Sync,
    check: impl Fn(&mut C, &[Step<N>]) + Sync,
) -> Counts {
    let default_workers = std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN);
    let workers = std::env::var("NOOSALT_TRACE_REPLAY_WORKERS")
        .ok()
        .and_then(|raw| raw.parse::<usize>().ok())
        .and_then(NonZeroUsize::new)
        .unwrap_or(default_workers);
    replay_reader(
        BufReader::new(std::fs::File::open(path).expect("cannot open model trace artifact")),
        workers,
        fixtures,
        check,
    )
}

pub fn replay_reader<C, const N: usize>(
    reader: impl BufRead,
    workers: NonZeroUsize,
    fixtures: impl Fn() -> C + Sync,
    check: impl Fn(&mut C, &[Step<N>]) + Sync,
) -> Counts {
    std::thread::scope(|scope| {
        // Backpressure follows the active CPU workers, never artifact size.
        // At most one queued trace per worker plus the trace being parsed.
        let (sender, receiver) = mpsc::sync_channel::<Vec<Step<N>>>(workers.get());
        let receiver = Arc::new(Mutex::new(receiver));
        let handles: Vec<_> = (0..workers.get())
            .map(|_| {
                let receiver = receiver.clone();
                let fixtures = &fixtures;
                let check = &check;
                scope.spawn(move || {
                    let mut fixtures = fixtures();
                    let mut counts = Counts::default();
                    loop {
                        // Never hold the queue lock while replaying a trace.
                        let trace = receiver.lock().unwrap().recv();
                        let Ok(trace) = trace else { break };
                        check(&mut fixtures, &trace);
                        counts.traces += 1;
                        counts.transitions += trace.len() - 1;
                    }
                    counts
                })
            })
            .collect();
        // If all workers fail, disconnect the producer rather than leaving
        // it blocked forever on a receiver retained only by this stack frame.
        drop(receiver);
        let mut expected = Counts {
            workers: workers.get(),
            ..Counts::default()
        };
        let mut trace = Vec::new();
        for (line, text) in reader.lines().enumerate() {
            let text = text.expect("cannot read model trace artifact");
            let (event, observation) = text.split_once('\t').expect("invalid model trace line");
            let step = Step {
                line: line + 1,
                event: tuple(event),
                observation: tuple(observation),
            };
            assert!(
                step.event[0] >= 0,
                "negative model action at line {}",
                step.line
            );
            if step.event[0] == 0 {
                assert_eq!(
                    step.event[2..],
                    [0, 0],
                    "unknown initial model payload at line {}",
                    step.line
                );
                if !trace.is_empty() {
                    sender
                        .send(std::mem::take(&mut trace))
                        .expect("model replay workers failed");
                }
                expected.traces += 1;
            } else {
                assert!(
                    !trace.is_empty(),
                    "model trace without initial state at line {}",
                    step.line
                );
                expected.transitions += 1;
            }
            trace.push(step);
        }
        assert!(!trace.is_empty(), "empty model trace artifact");
        sender.send(trace).expect("model replay workers failed");
        drop(sender);

        let mut actual = Counts {
            workers: workers.get(),
            ..Counts::default()
        };
        let mut failure = None;
        for handle in handles {
            match handle.join() {
                Ok(counts) => {
                    actual.traces += counts.traces;
                    actual.transitions += counts.transitions;
                }
                Err(error) if failure.is_none() => failure = Some(error),
                Err(_) => {}
            }
        }
        if let Some(error) = failure {
            std::panic::resume_unwind(error);
        }
        assert_eq!(
            actual, expected,
            "model replay lost or duplicated trace work"
        );
        actual
    })
}

fn tuple<const N: usize>(text: &str) -> [i64; N] {
    let mut fields = text.split(',');
    let result = std::array::from_fn(|_| {
        fields
            .next()
            .expect("short model trace tuple")
            .parse()
            .expect("invalid model trace integer")
    });
    assert!(fields.next().is_none(), "long model trace tuple");
    result
}
