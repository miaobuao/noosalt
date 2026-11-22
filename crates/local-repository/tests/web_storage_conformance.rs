#![allow(clippy::print_stdout, clippy::cast_sign_loss)]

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
            coord.writer_epoch() as i64,
            t0.epoch as i64,
            t1.epoch as i64,
            i64::from(t0.phase as u8),
            i64::from(t1.phase as u8),
            t0.view_rev as i64,
            t1.view_rev as i64,
            coord.persisted_rev() as i64,
            coord.persisted_epoch() as i64,
            coord.commit_count() as i64,
            (t0.pending_rev + t1.pending_rev) as i64,
            coord.last_result(),
        ]
    }

    fn apply(coord: &mut NamespaceFencingCoordinator<TABS>, event: [i64; 4]) {
        match event {
            [1, tab, 0, 0] => {
                let _ = coord.acquire_lock(tab as usize);
            }
            [2, tab, 0, 0] => {
                let _ = coord.begin_write(tab as usize);
            }
            [3, tab, 0, 0] => {
                let _ = coord.commit_ok(tab as usize);
            }
            [4, tab, persisted, 0] => {
                let _ = coord.commit_outcome_unknown(tab as usize, persisted == 1);
                assert_eq!(coord.tab(tab as usize).phase, TabPhase::Blocked);
            }
            [5, tab, 0, 0] => {
                let _ = coord.release_lock(tab as usize);
            }
            [6, tab, used_epoch, 0] => {
                let _ = coord.stale_write_attempt(tab as usize, used_epoch as u64);
            }
            [7, tab, 0, 0] => {
                let _ = coord.recover_tab(tab as usize);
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
