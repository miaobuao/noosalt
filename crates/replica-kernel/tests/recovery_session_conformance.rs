// Bounded public-API qualification replay. This does not refine cryptography,
// storage, backup authorization, control acceptance or a transport handshake.
#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]
#![cfg(not(target_arch = "wasm32"))]

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Waker};

use protocol_crypto::{DeviceSigningKey, RecoverySigner, RecoverySigningPurpose};
use protocol_types::replication::{RecoverySessionProof, SessionRole};
use protocol_types::*;
use replica_kernel::identity::DeviceChanges;
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::*;

#[allow(
    dead_code,
    reason = "shared test fixture or helper included across multiple integration tests"
)]
#[path = "model/support.rs"]
mod support;
use support::*;

#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;

fn connection() -> AuthenticatedConnection {
    AuthenticatedConnection::new(
        EndpointId::from_bytes([0xa1; 32]),
        EndpointId::from_bytes([0xa2; 32]),
        SessionRole::Responder,
    )
}

fn kernel(actors: &[Actor; 2], seed: u8) -> Kernel {
    let mut kernel = Kernel::new(&mut Entropy(seed)).unwrap();
    for actor in actors {
        kernel.add_identity(actor.identity()).unwrap();
    }
    kernel
}

struct Fixtures {
    actors: [Actor; 2],
    controls: [ControlRecord<DeviceChanges>; 3],
    proofs: [RecoverySessionProof; 11],
}

impl Fixtures {
    fn new() -> Self {
        let actors = [Actor::new(10), Actor::new(30)];
        let alice = &actors[0];
        let device = DeviceSigningKey::generate(&mut Entropy(0x72)).unwrap();
        let changes = DeviceChanges {
            enroll: vec![registration(alice.user, &device, 0x73)],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        };
        let controls = std::array::from_fn(|index| {
            user_record(
                alice,
                alice.genesis.id(),
                changes.clone(),
                u8::try_from(index).unwrap() + 1,
            )
        });
        let kernel = kernel(&actors, 0xf0);
        let link = connection();
        let start = kernel
            .begin_recovery_session(&link, PROFILE, alice.user, &mut Entropy(0x60))
            .unwrap();
        let mut exact = RecoverySessionProof {
            challenge: start.challenge().clone(),
            signature: Ed25519Signature::from_bytes([0; 64]),
        };
        exact.signature = alice
            .root
            .sign_recovery(
                RecoverySigningPurpose::SessionAuthentication,
                &exact.body_bytes(),
            )
            .unwrap();
        let proofs = std::array::from_fn(|kind| {
            let mut proof = exact.clone();
            match kind {
                0 | 10 => {}
                1 => proof.challenge.profile = ProtocolProfileId::from_bytes([9; 32]),
                2 => proof.challenge.user = actors[1].user,
                3 => proof.challenge.verifier = EndpointId::from_bytes([9; 32]),
                4 => proof.challenge.prover = EndpointId::from_bytes([9; 32]),
                5 => proof.challenge.verifier_role = SessionRole::Initiator,
                6 => proof.challenge.challenge = [9; 32],
                7 => {
                    proof.signature = actors[1]
                        .root
                        .sign_recovery(
                            RecoverySigningPurpose::SessionAuthentication,
                            &proof.body_bytes(),
                        )
                        .unwrap()
                }
                8 => {
                    proof.signature = alice
                        .root
                        .sign_recovery(RecoverySigningPurpose::RecoverUser, &proof.body_bytes())
                        .unwrap()
                }
                9 => proof.signature = Ed25519Signature::from_bytes([0; 64]),
                _ => unreachable!(),
            }
            proof
        });
        Self {
            actors,
            controls,
            proofs,
        }
    }
}

struct Replay {
    kernel: Option<Kernel>,
    foreign: Kernel,
    link: Option<AuthenticatedConnection>,
    start: Option<RecoverySessionStart>,
    session: Option<RecoverySession>,
    wait: Option<RecoverySessionInvalidated>,
    stage: i64,
    disturbed: i64,
    locked: bool,
    result: i64,
    heads: i64,
    scenario: i64,
}

impl Replay {
    fn new(fixtures: &Fixtures, scenario: i64) -> Self {
        assert!((0..2).contains(&scenario));
        let mut kernel = kernel(&fixtures.actors, 0xf0);
        if scenario == 1 {
            for control in &fixtures.controls[..2] {
                kernel.observe_user(control).unwrap();
            }
            assert!(
                kernel
                    .authenticate(fixtures.actors[0].subject(), &fixtures.actors[0].device)
                    .is_err()
            );
        }
        Self {
            kernel: Some(kernel),
            foreign: self::kernel(&fixtures.actors, 0xf1),
            link: Some(connection()),
            start: None,
            session: None,
            wait: None,
            stage: 0,
            disturbed: 0,
            locked: false,
            result: -1,
            heads: 0,
            scenario,
        }
    }

    fn kernel(&self) -> &Kernel {
        self.kernel.as_ref().unwrap_or(&self.foreign)
    }

    fn apply(&mut self, fixtures: &Fixtures, event: [i64; 4]) {
        assert_eq!(event[2..], [0, 0]);
        let kind = usize::try_from(event[1]).unwrap();
        self.heads = 0;
        match event[0] {
            1 => {
                assert_eq!(kind, 0);
                let start = self
                    .kernel()
                    .begin_recovery_session(
                        self.link.as_ref().unwrap(),
                        PROFILE,
                        fixtures.actors[0].user,
                        &mut Entropy(0x60),
                    )
                    .unwrap();
                self.wait = Some(start.invalidated());
                self.start = Some(start);
                self.stage = 1;
                self.result = 1;
            }
            2 => {
                let start = self.start.take().unwrap();
                let kernel = if kind == 10 {
                    &self.foreign
                } else {
                    self.kernel()
                };
                let completed = kernel.finish_recovery_session(start, &fixtures.proofs[kind]);
                self.result = i64::from(completed.is_ok());
                self.session = completed.ok();
                self.stage = if self.session.is_some() { 2 } else { 3 };
            }
            3 => {
                assert!(kind < 4);
                let other = connection();
                let link = if kind == 3 {
                    &other
                } else {
                    self.link.as_ref().unwrap_or(&other)
                };
                let user = fixtures.actors[usize::from(kind == 1)].user;
                let id = if kind == 2 {
                    UserControlId::from_object_id(ObjectId::from_bytes([0xff; 32]))
                } else {
                    fixtures.actors[0].genesis.id()
                };
                self.result = i64::from(
                    self.kernel()
                        .check_recovery_user_control(self.session.as_ref().unwrap(), link, user, id)
                        .is_ok(),
                );
            }
            4 => {
                assert!(kind < 6);
                match kind {
                    0 => {
                        self.start.take();
                        self.session.take();
                        self.stage = 3;
                    }
                    1 => {
                        self.kernel.as_mut().unwrap().lock().unwrap();
                        self.locked = true;
                    }
                    2 => {
                        self.kernel
                            .as_mut()
                            .unwrap()
                            .observe_user(&fixtures.controls[2])
                            .unwrap();
                    }
                    3 => self.link.as_mut().unwrap().close(),
                    4 => {
                        self.kernel.take();
                    }
                    5 => {
                        self.link.take();
                    }
                    _ => unreachable!(),
                }
                self.disturbed = i64::try_from(kind).unwrap() + 1;
                self.result = 1;
            }
            5 => {
                assert_eq!(kind, 0);
                // The verifier's independent healthy identity unlocks its
                // kernel; the recovered target remains forked.
                self.kernel
                    .as_mut()
                    .unwrap()
                    .unlock(fixtures.actors[1].subject(), &fixtures.actors[1].device)
                    .unwrap();
                self.locked = false;
                self.result = 1;
            }
            6 => {
                assert!(kind < 2);
                let other = connection();
                let link = if kind == 1 {
                    &other
                } else {
                    self.link.as_ref().unwrap_or(&other)
                };
                match self
                    .kernel()
                    .recovery_user_control_heads(self.session.as_ref().unwrap(), link)
                {
                    Ok(heads) => {
                        if self.scenario == 0 {
                            assert_eq!(heads.as_slice(), &[fixtures.actors[0].genesis.id()]);
                        } else {
                            let expected = CanonicalSet::new(vec![
                                UserControlId::from_object_id(fixtures.controls[0].object_id()),
                                UserControlId::from_object_id(fixtures.controls[1].object_id()),
                            ]);
                            assert_eq!(heads, expected);
                        }
                        self.heads = i64::try_from(heads.as_slice().len()).unwrap();
                        self.result = 1;
                    }
                    Err(_) => {
                        self.heads = 0;
                        self.result = 0;
                    }
                }
            }
            _ => panic!("unknown recovery-session action"),
        }
    }

    fn observation(&mut self) -> [i64; 11] {
        let expired = self.wait.as_mut().is_some_and(|wait| {
            Pin::new(wait)
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_ready()
        });
        let usable = self.session.as_ref().is_some_and(|session| {
            self.link
                .as_ref()
                .is_some_and(|link| self.kernel().check_recovery_session(session, link).is_ok())
        });
        [
            self.stage,
            i64::from(self.wait.is_some() && !expired),
            i64::from(self.locked),
            self.disturbed,
            i64::from(usable),
            self.scenario,
            i64::from(expired),
            self.result,
            self.heads,
            0,
            0,
        ]
    }
}

#[test]
#[ignore = "requires TLC recovery-session graph; run node verification/recovery-session/check.mjs through mise"]
fn replays_tlc_recovery_session_graph() {
    let path = std::env::var_os("NOOSALT_RECOVERY_SESSION_TRACES")
        .expect("missing TLC recovery-session trace artifact");
    let counts = trace_replay::replay::<_, 11>(path, Fixtures::new, |fixtures, trace| {
        let mut replay = Replay::new(fixtures, trace[0].event[1]);
        for (index, step) in trace.iter().enumerate() {
            if index > 0 {
                replay.apply(fixtures, step.event);
            }
            assert_eq!(
                replay.observation(),
                step.observation,
                "recovery-session observation mismatch at line {}",
                step.line
            );
        }
    });
    assert!(
        counts.traces > 2 && counts.transitions > 0,
        "empty recovery-session replay"
    );
    println!(
        "Replayed {} TLC traces and {} recovery-session transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
