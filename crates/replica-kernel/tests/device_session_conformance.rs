// Finite public-API conformance, not a transport/cryptographic proof or a
// complete refinement of arbitrary Rust executions.
#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]
#![cfg(not(target_arch = "wasm32"))]

use std::cell::Cell;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Wake, Waker};

use protocol_crypto::{
    CryptoError, DeviceSigner, DeviceSigningKey, DeviceSigningPurpose, EntropySource,
    EntropyUnavailable, ManagementSigningKey,
};
use protocol_types::control::ControlScope;
use protocol_types::replication::{
    DeviceSessionHello, DeviceSessionProof, SessionParty, SessionRole,
};
use protocol_types::*;
use replica_kernel::identity::DeviceChanges;
use replica_kernel::replication::{
    AuthenticatedConnection, ConnectionCloseGuard, ConnectionClosed,
};
use replica_kernel::*;

#[allow(
    dead_code,
    reason = "shared test fixture or helper included across multiple integration tests"
)]
#[path = "model/support.rs"]
mod support;
use support::*;

const SCENARIOS: usize = 10;
type Event = [i64; 4];
type Observation = [i64; 11];

fn kernel(actors: &[Actor; 3], seed: u8) -> Kernel {
    let mut kernel = Kernel::new(&mut Entropy(seed)).unwrap();
    for actor in actors {
        kernel.add_identity(actor.identity()).unwrap();
    }
    kernel
}

fn connection(actors: &[Actor; 3], role: SessionRole) -> AuthenticatedConnection {
    AuthenticatedConnection::new(
        actors[0].genesis.device.endpoint,
        actors[1].genesis.device.endpoint,
        role,
    )
}

struct Attempt {
    hello: DeviceSessionHello,
    proofs: [DeviceSessionProof; 6],
}

struct Fixtures {
    attempts: [Vec<Attempt>; 2],
    enrollments: [ControlRecord<DeviceChanges>; 3],
    retirements: [ControlRecord<DeviceChanges>; 2],
    genesis_ids: [UserControlId; 3],
    peer_enrollment_id: UserControlId,
}

impl Fixtures {
    fn new(actors: &[Actor; 3]) -> Self {
        let enrollments = std::array::from_fn(|index| {
            let actor = &actors[index];
            let idx = u8::try_from(index).unwrap();
            let key = DeviceSigningKey::generate(&mut Entropy(0x70 + idx)).unwrap();
            user_record(
                actor,
                actor.genesis.id(),
                DeviceChanges {
                    enroll: vec![registration(actor.user, &key, 0x73 + idx)],
                    retire: CanonicalSet::new(vec![]),
                    next_manager: None,
                },
                0x76 + idx,
            )
        });
        let retirements = std::array::from_fn(|index| {
            let actor = &actors[index];
            let idx = u8::try_from(index).unwrap();
            let key = DeviceSigningKey::generate(&mut Entropy(0x80 + idx)).unwrap();
            let manager = ManagementSigningKey::generate(
                ControlScope::User(actor.user),
                &mut Entropy(0x82 + idx),
            )
            .unwrap();
            user_record(
                actor,
                actor.genesis.id(),
                DeviceChanges {
                    enroll: vec![registration(actor.user, &key, 0x84 + idx)],
                    retire: CanonicalSet::new(vec![actor.subject().device]),
                    next_manager: Some(
                        Appointment::new(
                            1,
                            Subject {
                                user: actor.user,
                                device: key.device_id(),
                            },
                            &manager,
                        )
                        .unwrap(),
                    ),
                },
                0x86 + idx,
            )
        });
        let initial = kernel(actors, 0xf0);
        let attempts = std::array::from_fn(|role| {
            let role = [SessionRole::Initiator, SessionRole::Responder][role];
            let connection = connection(actors, role);
            (0..2)
                .map(|attempt| {
                    let start = initial
                        .begin_device_session(
                            &actors[0].caller(&initial),
                            &connection,
                            PROFILE,
                            actors[1].subject(),
                            &mut Entropy(nonce(attempt)),
                        )
                        .unwrap();
                    let hello = DeviceSessionHello {
                        profile: PROFILE,
                        role: role.peer(),
                        party: SessionParty {
                            subject: actors[1].subject(),
                            endpoint: actors[1].genesis.device.endpoint,
                            challenge: [nonce(attempt) + 1; 32],
                        },
                    };
                    let local = initial
                        .prove_device_session(start, &hello, &actors[0].device)
                        .unwrap();
                    let mut valid = local.proof().clone();
                    valid.role = role.peer();
                    let proofs = std::array::from_fn(|kind| {
                        let mut proof = valid.clone();
                        match kind {
                            0 | 4 | 5 => {}
                            1 => proof.role = role,
                            2 => challenge(&mut proof, role)[0] ^= 1,
                            3 => challenge(&mut proof, role.peer())[0] ^= 1,
                            _ => unreachable!(),
                        }
                        let purpose = if kind == 4 {
                            DeviceSigningPurpose::LocalAuthentication
                        } else {
                            DeviceSigningPurpose::SessionAuthentication
                        };
                        let signer = if kind == 5 {
                            &actors[0].device
                        } else {
                            &actors[1].device
                        };
                        proof.signature = signer.sign_device(purpose, &proof.body_bytes()).unwrap();
                        proof
                    });
                    Attempt { hello, proofs }
                })
                .collect()
        });
        let peer_enrollment_id = UserControlId::from_object_id(enrollments[1].object_id());
        Self {
            attempts,
            enrollments,
            retirements,
            genesis_ids: std::array::from_fn(|index| actors[index].genesis.id()),
            peer_enrollment_id,
        }
    }
}

fn nonce(attempt: usize) -> u8 {
    0x90 + 2 * u8::try_from(attempt).unwrap()
}

fn challenge(proof: &mut DeviceSessionProof, role: SessionRole) -> &mut [u8; 32] {
    &mut match role {
        SessionRole::Initiator => &mut proof.transcript.initiator,
        SessionRole::Responder => &mut proof.transcript.responder,
    }
    .challenge
}

struct CountingEntropy {
    calls: usize,
    nonce: u8,
    fail: bool,
}
impl EntropySource for CountingEntropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        self.calls += 1;
        assert_eq!(self.calls, 1);
        output.fill(self.nonce);
        if self.fail {
            Err(EntropyUnavailable)
        } else {
            Ok(())
        }
    }
}

struct CountingSigner<'a> {
    device: &'a DeviceSigningKey,
    calls: Cell<i64>,
    fail: bool,
}
impl DeviceSigner for CountingSigner<'_> {
    fn device_id(&self) -> DeviceId {
        self.device.device_id()
    }
    fn sign_device(
        &self,
        purpose: DeviceSigningPurpose,
        body: &[u8],
    ) -> Result<Ed25519Signature, CryptoError> {
        self.calls.set(self.calls.get() + 1);
        if self.fail {
            Err(CryptoError::EntropyUnavailable)
        } else {
            self.device.sign_device(purpose, body)
        }
    }
}

struct Replay {
    kernel: Kernel,
    caller: Caller,
    connection: AuthenticatedConnection,
    transport_watcher: Option<ConnectionCloseGuard>,
    other: AuthenticatedConnection,
    closure: ConnectionClosed,
    unpolled_closure: ConnectionClosed,
    other_closure: ConnectionClosed,
    wakes: Arc<ClosureWakes>,
    start: Option<DeviceSessionStart>,
    pending: Option<PendingDeviceSession>,
    session: Option<DeviceSession>,
    attempt_invalidation: Option<QualificationWait>,
    session_invalidation: Option<QualificationWait>,
    session_open: bool,
    attempts: usize,
    change: i64,
    stamp: i64,
    session_stamp: i64,
    sign_calls: i64,
    scenario: usize,
    result: i64,
}

#[derive(Default)]
struct ClosureWakes(AtomicUsize);

impl Wake for ClosureWakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

struct QualificationWait {
    notification: DeviceSessionInvalidated,
    wakes: Arc<ClosureWakes>,
}

impl QualificationWait {
    fn new(notification: DeviceSessionInvalidated) -> Self {
        let mut wait = Self {
            notification,
            wakes: Arc::default(),
        };
        wait.check(false);
        wait
    }

    fn check(&mut self, invalid: bool) {
        let waker = Waker::from(self.wakes.clone());
        assert_eq!(
            Pin::new(&mut self.notification)
                .poll(&mut Context::from_waker(&waker))
                .is_ready(),
            invalid
        );
        assert_eq!(self.wakes.0.load(Ordering::Relaxed) > 0, invalid);
    }
}

impl Replay {
    fn new(actors: &[Actor; 3], scenario: usize) -> Self {
        let kernel = kernel(actors, 0xf0);
        let role = if scenario == 1 {
            SessionRole::Responder
        } else {
            SessionRole::Initiator
        };
        let observed = connection(actors, role);
        let transport_watcher = Some(observed.close_on_drop());
        let closure = observed.closed();
        let unpolled_closure = observed.closed();
        let other = connection(actors, role);
        let other_closure = other.closed();
        Self {
            caller: actors[0].caller(&kernel),
            kernel,
            connection: observed,
            transport_watcher,
            other,
            closure,
            unpolled_closure,
            other_closure,
            wakes: Arc::default(),
            start: None,
            pending: None,
            session: None,
            attempt_invalidation: None,
            session_invalidation: None,
            session_open: false,
            attempts: 0,
            change: 0,
            stamp: -1,
            session_stamp: -1,
            sign_calls: 0,
            scenario,
            result: -1,
        }
    }

    fn role(&self) -> usize {
        usize::from(self.scenario == 1)
    }
    fn epoch(&self) -> i64 {
        if [0, 1, 4, 9].contains(&self.scenario) {
            0
        } else {
            self.change
        }
    }
    fn stage(&self) -> i64 {
        if self.start.is_some() {
            1
        } else if self.pending.is_some() {
            2
        } else {
            0
        }
    }

    fn token_current(&self, stamp: i64) -> bool {
        !(self.scenario == 7 && self.change == 1)
            && !(self.scenario == 9 && self.change > 0)
            && stamp == self.epoch()
    }

    fn apply(&mut self, actors: &[Actor; 3], fixtures: &Fixtures, event: Event) {
        assert_eq!(event[2..], [0, 0], "unknown session payload");
        self.result = match event[0] {
            1 => {
                assert_eq!(self.stage(), 0);
                assert!(self.attempts < 2);
                let kind = argument(event[1], 2);
                let mut entropy = CountingEntropy {
                    calls: 0,
                    nonce: nonce(self.attempts),
                    fail: kind == 1,
                };
                let result = self.kernel.begin_device_session(
                    &self.caller,
                    &self.connection,
                    PROFILE,
                    actors[1].subject(),
                    &mut entropy,
                );
                let used_entropy = result.is_ok()
                    || matches!(
                        &result,
                        Err(RuleError::Crypto(CryptoError::EntropyUnavailable))
                    );
                assert_eq!(entropy.calls, usize::from(used_entropy));
                if let Ok(start) = result {
                    self.attempt_invalidation = Some(QualificationWait::new(start.invalidated()));
                    self.start = Some(start);
                    self.attempts += 1;
                    self.stamp = self.epoch();
                    1
                } else {
                    0
                }
            }
            2 => {
                let kind = argument(event[1], 5);
                let start = self.start.take().expect("sign without a fresh start");
                let attempt = &fixtures.attempts[self.role()][self.attempts - 1];
                let mut hello = attempt.hello.clone();
                match kind {
                    0 | 4 => {}
                    1 => hello.role = hello.role.peer(),
                    2 => hello.party.endpoint = actors[0].genesis.device.endpoint,
                    3 => hello.profile = ProtocolProfileId::from_bytes([0xff; 32]),
                    _ => unreachable!(),
                }
                let signer = CountingSigner {
                    device: &actors[0].device,
                    calls: Cell::new(0),
                    fail: kind == 4,
                };
                let result = self.kernel.prove_device_session(start, &hello, &signer);
                self.sign_calls += signer.calls.get();
                if let Ok(pending) = result {
                    assert_eq!(pending.proof().transcript, attempt.proofs[0].transcript);
                    self.pending = Some(pending);
                    1
                } else {
                    self.attempt_invalidation.take().unwrap().check(true);
                    self.stamp = -1;
                    0
                }
            }
            3 => {
                let kind = argument(event[1], 6);
                let pending = self.pending.take().expect("finish without a pending proof");
                let proof = &fixtures.attempts[self.role()][self.attempts - 1].proofs[kind];
                let result = self.kernel.finish_device_session(pending, proof);
                let accepted = result.is_ok();
                if let Ok(session) = result {
                    assert_eq!(session.profile(), PROFILE);
                    self.session = Some(session);
                    if let Some(mut previous) = self.session_invalidation.take() {
                        previous.check(true);
                    }
                    self.session_invalidation = self.attempt_invalidation.take();
                    self.session_open = true;
                    self.session_stamp = self.stamp;
                } else {
                    self.attempt_invalidation.take().unwrap().check(true);
                }
                self.stamp = -1;
                i64::from(accepted)
            }
            4 => {
                let which = argument(event[1], 2);
                let connection = if which == 0 {
                    &self.connection
                } else {
                    &self.other
                };
                i64::from(self.session.as_ref().is_some_and(|session| {
                    match self.kernel.check_device_session(session, connection) {
                        Ok(peer) => {
                            assert_eq!(peer, actors[1].subject());
                            true
                        }
                        Err(_) => false,
                    }
                }))
            }
            5 => {
                assert_eq!(event[1], 0);
                assert_eq!(self.change, 0);
                match self.scenario {
                    2 => {
                        self.kernel.observe_user(&fixtures.enrollments[0]).unwrap();
                    }
                    3 => {
                        self.kernel.observe_user(&fixtures.enrollments[1]).unwrap();
                    }
                    4 => {
                        self.kernel.observe_user(&fixtures.enrollments[2]).unwrap();
                    }
                    5 => {
                        self.kernel.observe_user(&fixtures.retirements[1]).unwrap();
                    }
                    6 => {
                        self.kernel.observe_user(&fixtures.retirements[0]).unwrap();
                    }
                    7 => {
                        self.kernel.lock().unwrap();
                    }
                    8 => {
                        self.kernel = kernel(actors, 0xf1);
                        self.caller = actors[0].caller(&self.kernel);
                    }
                    9 => {
                        self.transport_watcher.take();
                    }
                    _ => panic!("unknown session disturbance"),
                }
                self.change = 1;
                1
            }
            6 => {
                assert_eq!(event[1], 0);
                assert_eq!(self.scenario, 7);
                assert_eq!(self.change, 1);
                self.caller = self
                    .kernel
                    .unlock(actors[0].subject(), &actors[0].device)
                    .unwrap();
                self.change = 2;
                1
            }
            7 => {
                assert_eq!(event[1], 0);
                assert!(self.session_open);
                self.session.as_mut().unwrap().close();
                self.session_open = false;
                1
            }
            _ => panic!("unknown session action"),
        };
    }

    fn observation(&mut self, actors: &[Actor; 3], fixtures: &Fixtures) -> Observation {
        let peer = actors[1].subject();
        // Passive transport-observation notifications must not change the
        // modeled authentication projection or wake for identity/session edits.
        let closed = self.scenario == 9 && self.change > 0;
        let waker = Waker::from(self.wakes.clone());
        let mut cx = Context::from_waker(&waker);
        assert_eq!(Pin::new(&mut self.closure).poll(&mut cx).is_ready(), closed);
        assert_eq!(self.wakes.0.load(Ordering::Relaxed), usize::from(closed));
        assert!(Pin::new(&mut self.other_closure).poll(&mut cx).is_pending());
        if closed {
            assert!(
                Pin::new(&mut self.unpolled_closure)
                    .poll(&mut cx)
                    .is_ready()
            );
            assert!(
                Pin::new(&mut self.connection.closed())
                    .poll(&mut cx)
                    .is_ready()
            );
        }
        let attempt_invalid = !self.token_current(self.stamp);
        if let Some(wait) = &mut self.attempt_invalidation {
            wait.check(attempt_invalid);
        }
        let session_invalid = !self.session_open || !self.token_current(self.session_stamp);
        if let Some(wait) = &mut self.session_invalidation {
            wait.check(session_invalid);
        }
        let usable = self.session.as_ref().is_some_and(|session| {
            self.kernel.check_device_session(session, &self.connection) == Ok(peer)
        });
        if let Some(session) = &self.session {
            for (connection, same) in [(&self.connection, true), (&self.other, false)] {
                let head = self.kernel.replica_user_control_head(session, connection);
                if !session_invalid && same {
                    let expected = if self.scenario == 3 && self.change > 0 {
                        fixtures.peer_enrollment_id
                    } else {
                        fixtures.genesis_ids[1]
                    };
                    assert_eq!(head, Ok(expected), "identity head escaped its session");
                } else {
                    assert!(head.is_err(), "stale session disclosed an identity head");
                }
                for (index, actor) in actors.iter().enumerate() {
                    let allowed = !session_invalid && same && index == 1;
                    assert_eq!(
                        self.kernel
                            .check_replica_user_control(
                                session,
                                connection,
                                actor.user,
                                fixtures.genesis_ids[index],
                            )
                            .is_ok(),
                        allowed,
                        "identity original escaped its device-session scope"
                    );
                }
                assert!(
                    self.kernel
                        .check_replica_user_control(
                            session,
                            connection,
                            peer.user,
                            UserControlId::from_object_id(ObjectId::from_bytes([0xff; 32])),
                        )
                        .is_err()
                );
            }
        }
        [
            self.stage(),
            i64::try_from(self.attempts).unwrap(),
            self.change,
            i64::from(self.session.is_some()),
            i64::from(usable),
            self.stamp,
            self.session_stamp,
            self.sign_calls,
            self.result,
            i64::try_from(self.role()).unwrap(),
            i64::from(self.session_open),
        ]
    }
}

fn argument(value: i64, count: usize) -> usize {
    let value = usize::try_from(value).expect("negative session argument");
    assert!(value < count, "unknown session argument");
    value
}

#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;

#[test]
#[ignore = "requires TLC device-session graph; run node verification/device-session/check.mjs through mise"]
fn replays_tlc_device_session_graph() {
    let path = std::env::var_os("NOOSALT_DEVICE_SESSION_TRACES")
        .expect("missing TLC device-session trace artifact");
    let counts = trace_replay::replay::<_, 11>(
        path,
        || {
            let actors = [Actor::new(10), Actor::new(30), Actor::new(50)];
            let fixtures = Fixtures::new(&actors);
            (actors, fixtures)
        },
        |(actors, fixtures), trace| {
            let mut replay = Replay::new(actors, argument(trace[0].event[1], SCENARIOS));
            for (index, step) in trace.iter().enumerate() {
                if index > 0 {
                    replay.apply(actors, fixtures, step.event);
                }
                assert_eq!(
                    replay.observation(actors, fixtures),
                    step.observation,
                    "session observation mismatch at line {}",
                    step.line
                );
            }
        },
    );
    assert!(
        counts.traces > SCENARIOS && counts.transitions > 0,
        "empty TLC device-session replay"
    );
    println!(
        "Replayed {} TLC traces and {} device-session transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
