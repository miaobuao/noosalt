#![cfg(not(target_arch = "wasm32"))]

use std::cell::Cell;
use std::io::Cursor;
use std::num::NonZeroUsize;
use std::rc::Rc;
use std::sync::{
    Barrier,
    atomic::{AtomicUsize, Ordering},
};

#[allow(
    dead_code,
    reason = "shared test fixture or helper included across multiple integration tests"
)]
#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;

fn line(action: usize, argument: usize) -> String {
    format!("{action},{argument},0,0\t0,0,0,0,0,0,0,0,0,0,0\n")
}

#[test]
fn independent_worlds_run_in_parallel_but_every_trace_stays_ordered_and_checked() {
    let barrier = Barrier::new(2);
    let initialized = AtomicUsize::new(0);
    let checked = AtomicUsize::new(0);
    let source = format!(
        "{}{}{}{}{}",
        line(0, 0),
        line(1, 0),
        line(0, 1),
        line(1, 1),
        line(2, 1)
    );
    let counts = trace_replay::replay_reader::<_, 11>(
        Cursor::new(source),
        NonZeroUsize::new(2).unwrap(),
        || {
            initialized.fetch_add(1, Ordering::SeqCst);
            // Fixtures need not be Send or Sync: they are born in the worker.
            Rc::new(Cell::new(0))
        },
        |world, steps| {
            assert_eq!(world.get(), 0);
            world.set(1);
            barrier.wait();
            assert_eq!(steps[0].event[0], 0);
            let first = if steps[0].event[1] == 0 { 1 } else { 3 };
            for (index, step) in steps.iter().enumerate() {
                assert_eq!(step.line, first + index);
                assert_eq!(step.event[0], i64::try_from(index).unwrap());
                assert_eq!(step.observation, [0; 11]);
                checked.fetch_add(1, Ordering::SeqCst);
            }
        },
    );
    assert_eq!(initialized.load(Ordering::SeqCst), 2);
    assert_eq!(checked.load(Ordering::SeqCst), 5);
    assert_eq!(
        counts,
        trace_replay::Counts {
            traces: 2,
            transitions: 3,
            workers: 2
        }
    );
}

#[test]
fn malformed_artifacts_and_worker_failures_never_become_success_or_block_the_producer() {
    let malformed = [
        String::new(),
        line(1, 0),
        "0,0,0\t0,0,0,0,0,0,0,0,0,0,0\n".into(),
        "0,0,0,0\t0,0,0\n".into(),
        line(0, 0) + "bad\n",
        line(0, 0) + "-1,0,0,0\t0,0,0,0,0,0,0,0,0,0,0\n",
        "0,0,0,0\t9223372036854775808,0,0,0,0,0,0,0,0,0,0\n".into(),
    ];
    for source in malformed {
        assert!(
            std::panic::catch_unwind(|| trace_replay::replay_reader::<_, 11>(
                Cursor::new(source),
                NonZeroUsize::MIN,
                || (),
                |_, _| {}
            ))
            .is_err()
        );
    }
    // Fill beyond the bounded queue after its sole consumer panics.
    let source: String = (0..32).map(|scenario| line(0, scenario)).collect();
    assert!(
        std::panic::catch_unwind(|| trace_replay::replay_reader::<_, 11>(
            Cursor::new(source),
            NonZeroUsize::MIN,
            || (),
            |_, _| panic!("projection mismatch")
        ))
        .is_err()
    );
    assert!(
        std::panic::catch_unwind(|| trace_replay::replay_reader::<_, 11>(
            Cursor::new(line(0, 0)),
            NonZeroUsize::MIN,
            || panic!("fixture failure"),
            |_: &mut (), _| {}
        ))
        .is_err()
    );
}

#[test]
fn observation_shapes_are_model_specific_and_still_strict() {
    let source = "0,0,0,0\t1,2,3,4,5,6\n1,0,0,0\t6,5,4,3,2,1\n";
    let counts = trace_replay::replay_reader::<_, 6>(
        Cursor::new(source),
        NonZeroUsize::MIN,
        || (),
        |_, steps| {
            assert_eq!(steps.len(), 2);
            assert_eq!(steps[0].observation, [1, 2, 3, 4, 5, 6]);
            assert_eq!(steps[1].observation, [6, 5, 4, 3, 2, 1]);
        },
    );
    assert_eq!((counts.traces, counts.transitions), (1, 1));
    for source in ["0,0,0,0\t1,2,3,4,5\n", "0,0,0,0\t1,2,3,4,5,6,7\n"] {
        assert!(
            std::panic::catch_unwind(|| trace_replay::replay_reader::<_, 6>(
                Cursor::new(source),
                NonZeroUsize::MIN,
                || (),
                |_, _| {}
            ))
            .is_err()
        );
    }
}
