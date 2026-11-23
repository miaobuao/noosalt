#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]

#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;

mod formal {
    use local_repository::wasm_fencing::{NamespaceFencingCoordinator, TabPhase};

    use crate::trace_replay;

    const TABS: usize = 2;

    fn projection(coord: &NamespaceFencingCoordinator<TABS>) -> [i64; 13] {
        let holders = coord.holders();
        let holders_mask = i64::from(holders.contains(&0)) + 2 * i64::from(holders.contains(&1));
        let t0 = coord.tab(0);
        let t1 = coord.tab(1);
        [
            holders_mask,
            i64::try_from(coord.writer_epoch()).unwrap(),
            i64::try_from(t0.epoch).unwrap(),
            i64::try_from(t1.epoch).unwrap(),
            i64::from(t0.phase as u8),
            i64::from(t1.phase as u8),
            i64::try_from(t0.view_rev).unwrap(),
            i64::try_from(t1.view_rev).unwrap(),
            i64::try_from(coord.persisted_rev()).unwrap(),
            i64::try_from(coord.persisted_epoch()).unwrap(),
            i64::try_from(coord.commit_count()).unwrap(),
            i64::try_from(t0.pending_rev + t1.pending_rev).unwrap(),
            coord.last_result(),
        ]
    }

    fn apply(coord: &mut NamespaceFencingCoordinator<TABS>, event: [i64; 4]) {
        match event {
            [1, tab, 0, 0] => {
                let _ = coord.acquire_lock(usize::try_from(tab).unwrap());
            }
            [2, tab, 0, 0] => {
                let _ = coord.begin_write(usize::try_from(tab).unwrap());
            }
            [3, tab, 0, 0] => {
                let _ = coord.commit_ok(usize::try_from(tab).unwrap());
            }
            [4, tab, persisted, 0] => {
                let tab = usize::try_from(tab).unwrap();
                let _ = coord.commit_outcome_unknown(tab, persisted == 1);
                assert_eq!(coord.tab(tab).phase, TabPhase::Blocked);
            }
            [5, tab, 0, 0] => {
                let _ = coord.release_lock(usize::try_from(tab).unwrap());
            }
            [6, tab, used_epoch, 0] => {
                let _ = coord.stale_write_attempt(usize::try_from(tab).unwrap(), used_epoch as u64);
            }
            [7, tab, 0, 0] => {
                let _ = coord.recover_tab(usize::try_from(tab).unwrap());
            }
            other => panic!("unexpected WebStorage trace event: {other:?}"),
        }
    }

    #[test]
    #[ignore = "driven by verification/web-storage/check.mjs with NOOSALT_WEB_STORAGE_TRACES"]
    fn replays_tlc_web_storage_graph() {
        let trace_path = std::env::var("NOOSALT_WEB_STORAGE_TRACES")
            .expect("NOOSALT_WEB_STORAGE_TRACES must point to TLC trace artifact");
        let counts = trace_replay::replay(
            trace_path,
            NamespaceFencingCoordinator::<TABS>::new,
            |coord, steps| {
                *coord = NamespaceFencingCoordinator::new();
                let init = &steps[0];
                assert_eq!(init.event[0], 0);
                assert_eq!(
                    projection(coord),
                    init.observation,
                    "TLC conformance mismatch at trace line {}: initial state",
                    init.line
                );
                for step in &steps[1..] {
                    apply(coord, step.event);
                    assert_eq!(
                        projection(coord),
                        step.observation,
                        "TLC conformance mismatch at trace line {} (event {:?})",
                        step.line,
                        step.event
                    );
                }
            },
        );
        println!(
            "Replayed {} TLC traces and {} web-storage transitions on {} workers",
            counts.traces, counts.transitions, counts.workers
        );
    }
}
