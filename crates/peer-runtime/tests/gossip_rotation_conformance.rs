#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]
#![cfg(not(target_arch = "wasm32"))]
#![forbid(unsafe_code)]

#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;

mod formal {
    use peer_runtime::gossip::{GossipTopicModel, ReconcilePhaseOutcome};
    use protocol_types::EndpointId;
    use protocol_types::envelope::PhaseSecretCommitment;

    use super::trace_replay;

    fn phase_commitment(phase: i64) -> PhaseSecretCommitment {
        assert!((1..=3).contains(&phase), "invalid modeled phase: {phase}");
        PhaseSecretCommitment::from_bytes([u8::try_from(phase).unwrap(); 32])
    }

    fn phase_index(commitment: Option<PhaseSecretCommitment>) -> i64 {
        match commitment {
            None => 0,
            Some(c) => {
                let tag = c.as_bytes()[0];
                assert!((1..=3).contains(&tag), "unexpected phase commitment tag");
                i64::from(tag)
            }
        }
    }

    fn sender_endpoint(sender: i64) -> EndpointId {
        assert!(
            (0..=1).contains(&sender),
            "invalid modeled sender: {sender}"
        );
        EndpointId::from_bytes([u8::try_from(sender).unwrap() + 1; 32])
    }

    struct Replay {
        scenario: i64,
        model: GossipTopicModel,
        last_result: i64,
    }

    impl Replay {
        fn new(scenario: i64) -> Self {
            Self {
                scenario,
                model: GossipTopicModel::new(),
                last_result: -1,
            }
        }

        fn apply(&mut self, event: [i64; 4]) {
            match event[0] {
                1 => {
                    let outcome = self.model.reconcile_phase(phase_commitment(event[1]));
                    self.last_result = match outcome {
                        ReconcilePhaseOutcome::Unchanged => 0,
                        ReconcilePhaseOutcome::Subscribed
                        | ReconcilePhaseOutcome::Rotated { .. } => 1,
                    };
                }
                2 => {
                    let accepted = self.model.deliver_hint(
                        phase_commitment(event[1]),
                        sender_endpoint(event[2]),
                        event[3] as u64,
                    );
                    self.last_result = i64::from(accepted);
                }
                3 => {
                    let expired = self.model.expire_drain(phase_commitment(event[1]));
                    self.last_result = i64::from(expired);
                }
                4 => {
                    let accepted = self.model.handle_lag(phase_commitment(event[1]));
                    self.last_result = i64::from(accepted);
                }
                5 => {
                    self.model.reset();
                    self.last_result = 1;
                }
                other => panic!("unknown gossip-rotation action: {other}"),
            }
        }

        fn observation(&self) -> [i64; 8] {
            let drain_mask = (1..=3_i64).fold(0_i64, |mask, phase| {
                if self.model.is_draining(phase_commitment(phase)) {
                    mask | (1_i64 << (phase - 1))
                } else {
                    mask
                }
            });
            [
                self.scenario,
                phase_index(self.model.active()),
                drain_mask,
                i64::try_from(self.model.last_seen_seq(sender_endpoint(0))).unwrap(),
                i64::try_from(self.model.last_seen_seq(sender_endpoint(1))).unwrap(),
                i64::from(self.model.control_dirty()),
                i64::from(self.model.catalog_dirty()),
                self.last_result,
            ]
        }
    }

    #[test]
    #[ignore = "requires TLC gossip-rotation graph; run node verification/gossip-rotation/check.mjs"]
    fn replays_tlc_gossip_rotation_graph() {
        let path = std::env::var_os("NOOSALT_GOSSIP_ROTATION_TRACES")
            .expect("missing gossip-rotation trace artifact");
        let counts = trace_replay::replay::<_, 8>(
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
                        "TLC conformance mismatch at trace line {} (scenario {}, event {:?})",
                        step.line,
                        scenario,
                        step.event,
                    );
                }
            },
        );
        assert!(counts.traces > 2 && counts.transitions > 0);
        println!(
            "Replayed {} TLC traces and {} gossip-rotation transitions on {} workers",
            counts.traces, counts.transitions, counts.workers
        );
    }
}
