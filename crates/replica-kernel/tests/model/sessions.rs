use std::cell::{Cell, RefCell};

use protocol_crypto::{
    CryptoError, DeviceSigner, DeviceSigningKey, DeviceSigningPurpose, EntropySource,
    EntropyUnavailable, ManagementSigningKey,
};
use protocol_types::codec::WireValue;
use protocol_types::control::ControlScope;
use protocol_types::replication::{DeviceSessionHello, DeviceSessionProof, SessionRole};
use protocol_types::*;
use replica_kernel::identity::DeviceChanges;
use replica_kernel::replication::{AuthenticatedConnection, ConnectionCloseGuard};
use replica_kernel::*;

use super::support::*;

#[path = "sessions/invalidation.rs"]
mod invalidation;

fn connection(local: &Actor, peer: &Actor, role: SessionRole) -> AuthenticatedConnection {
    AuthenticatedConnection::new(
        local.genesis.device.endpoint,
        peer.genesis.device.endpoint,
        role,
    )
}

fn start(
    kernel: &Kernel,
    local: &Actor,
    peer: &Actor,
    connection: &AuthenticatedConnection,
    nonce: u8,
) -> DeviceSessionStart {
    kernel
        .begin_device_session(
            &local.caller(kernel),
            connection,
            PROFILE,
            peer.subject(),
            &mut Entropy(nonce),
        )
        .unwrap()
}

fn pending(
    kernel: &Kernel,
    actors: [&Actor; 2],
    connections: [&AuthenticatedConnection; 2],
    nonce: u8,
) -> [PendingDeviceSession; 2] {
    let [alice, bob] = actors;
    let a = start(kernel, alice, bob, connections[0], nonce);
    let b = start(kernel, bob, alice, connections[1], nonce.wrapping_add(1));
    let a_hello = a.hello().clone();
    let b_hello = b.hello().clone();
    [
        kernel
            .prove_device_session(a, &b_hello, &alice.device)
            .unwrap(),
        kernel
            .prove_device_session(b, &a_hello, &bob.device)
            .unwrap(),
    ]
}

struct NoEntropy;
impl EntropySource for NoEntropy {
    fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        panic!("invalid session input must fail before entropy")
    }
}

struct Signer<'a> {
    device: &'a DeviceSigningKey,
    calls: Cell<usize>,
    result: Result<Ed25519Signature, CryptoError>,
}
impl DeviceSigner for Signer<'_> {
    fn device_id(&self) -> DeviceId {
        self.device.device_id()
    }
    fn sign_device(
        &self,
        _: DeviceSigningPurpose,
        _: &[u8],
    ) -> Result<Ed25519Signature, CryptoError> {
        self.calls.set(self.calls.get() + 1);
        self.result
    }
}

fn enroll(kernel: &mut Kernel, actor: &Actor, nonce: u8) {
    let key = DeviceSigningKey::generate(&mut Entropy(nonce)).unwrap();
    let record = user_record(
        actor,
        actor.genesis.id(),
        DeviceChanges {
            enroll: vec![registration(actor.user, &key, nonce)],
            retire: CanonicalSet::new(vec![]),
            next_manager: None,
        },
        nonce,
    );
    kernel.observe_user(&record).unwrap();
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn mutual_session_is_bound_to_exact_live_connection_and_grants_no_domain_role() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (kernel, _) = setup_ready(&[&alice, &bob]);
    let mut remote = Kernel::new(&mut Entropy(0xf1)).unwrap();
    remote.add_identity(alice.identity()).unwrap();
    remote.add_identity(bob.identity()).unwrap();
    let mut a = connection(&alice, &bob, SessionRole::Initiator);
    let b = connection(&bob, &alice, SessionRole::Responder);
    let a_start = start(&kernel, &alice, &bob, &a, 0x91);
    let b_start = start(&remote, &bob, &alice, &b, 0x92);
    let a_hello = a_start.hello().clone();
    let a_pending = kernel
        .prove_device_session(a_start, b_start.hello(), &alice.device)
        .unwrap();
    let b_pending = remote
        .prove_device_session(b_start, &a_hello, &bob.device)
        .unwrap();
    assert_eq!(a_pending.proof().transcript, b_pending.proof().transcript);
    let a_proof =
        DeviceSessionProof::from_canonical_bytes(&a_pending.proof().to_canonical_bytes()).unwrap();
    let a_session = kernel
        .finish_device_session(a_pending, b_pending.proof())
        .unwrap();
    let b_session = remote.finish_device_session(b_pending, &a_proof).unwrap();
    assert_eq!(a_session.profile(), PROFILE);
    assert_eq!(
        kernel.check_device_session(&a_session, &a),
        Ok(bob.subject())
    );
    assert_eq!(
        remote.check_device_session(&b_session, &b),
        Ok(alice.subject())
    );
    let different = connection(&alice, &bob, SessionRole::Initiator);
    assert_eq!(
        kernel.check_device_session(&a_session, &different),
        Err(RuleError::StaleGeneration)
    );
    assert_eq!(
        kernel.authority(DOMAIN).unwrap().can_edit(bob.user),
        Err(RuleError::NotAuthorized)
    );
    assert!(matches!(
        kernel.open_read(&bob.caller(&kernel), DOMAIN, RESOURCE, &[]),
        Err(RuleError::NotAuthorized)
    ));
    a.close();
    assert_eq!(
        kernel.check_device_session(&a_session, &a),
        Err(RuleError::StaleGeneration)
    );
    assert_eq!(
        kernel.check_device_session(&a_session, &different),
        Err(RuleError::StaleGeneration)
    );
    assert_eq!(
        remote.check_device_session(&b_session, &b),
        Ok(alice.subject())
    );
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn session_start_rejects_untrusted_identity_or_transport_before_entropy() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);
    let (mut kernel, _) = setup(&[&alice, &bob]);
    let caller = alice.caller(&kernel);
    for (local, peer, subject, error) in [
        (
            bob.genesis.device.endpoint,
            alice.genesis.device.endpoint,
            bob.subject(),
            RuleError::WrongScope,
        ),
        (
            alice.genesis.device.endpoint,
            carol.genesis.device.endpoint,
            bob.subject(),
            RuleError::WrongScope,
        ),
        (
            alice.genesis.device.endpoint,
            bob.genesis.device.endpoint,
            carol.subject(),
            RuleError::NotAuthorized,
        ),
        (
            alice.genesis.device.endpoint,
            alice.genesis.device.endpoint,
            alice.subject(),
            RuleError::WrongSubject,
        ),
    ] {
        let connection = AuthenticatedConnection::new(local, peer, SessionRole::Initiator);
        assert!(
            matches!(kernel.begin_device_session(&caller, &connection, PROFILE, subject, &mut NoEntropy), Err(e) if e == error)
        );
    }
    let mut a = connection(&alice, &bob, SessionRole::Initiator);
    a.close();
    assert!(matches!(
        kernel.begin_device_session(&caller, &a, PROFILE, bob.subject(), &mut NoEntropy),
        Err(RuleError::StaleGeneration)
    ));
    let a = connection(&alice, &bob, SessionRole::Initiator);
    kernel.lock().unwrap();
    assert!(matches!(
        kernel.begin_device_session(&caller, &a, PROFILE, bob.subject(), &mut NoEntropy),
        Err(RuleError::Locked)
    ));
    kernel.unlock(alice.subject(), &alice.device).unwrap();
    assert!(matches!(
        kernel.begin_device_session(&caller, &a, PROFILE, bob.subject(), &mut NoEntropy),
        Err(RuleError::StaleGeneration)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn a_closure_watcher_stops_session_start_before_entropy_and_after_entropy_callbacks() {
    struct ClosingEntropy {
        guard: Option<ConnectionCloseGuard>,
        fail: bool,
        calls: usize,
    }
    impl EntropySource for ClosingEntropy {
        fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            self.calls += 1;
            output.fill(0x91);
            self.guard.take();
            if self.fail {
                Err(EntropyUnavailable)
            } else {
                Ok(())
            }
        }
    }
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (kernel, _) = setup(&[&alice, &bob]);
    let caller = alice.caller(&kernel);
    for fail in [false, true] {
        let connection = connection(&alice, &bob, SessionRole::Initiator);
        let mut entropy = ClosingEntropy {
            guard: Some(connection.close_on_drop()),
            fail,
            calls: 0,
        };
        assert!(matches!(
            kernel.begin_device_session(&caller, &connection, PROFILE, bob.subject(), &mut entropy),
            Err(RuleError::StaleGeneration)
        ));
        assert_eq!(entropy.calls, 1);
        assert!(entropy.guard.is_none());
        assert!(matches!(
            kernel.begin_device_session(
                &caller,
                &connection,
                PROFILE,
                bob.subject(),
                &mut NoEntropy
            ),
            Err(RuleError::StaleGeneration)
        ));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn peer_hello_must_match_trusted_configuration_before_signing() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (kernel, _) = setup(&[&alice, &bob]);
    let a = connection(&alice, &bob, SessionRole::Initiator);
    let b = connection(&bob, &alice, SessionRole::Responder);
    let hello = start(&kernel, &bob, &alice, &b, 0x92).hello().clone();
    let signer = Signer {
        device: &alice.device,
        calls: Cell::new(0),
        result: Err(CryptoError::EntropyUnavailable),
    };
    for field in 0..5 {
        let mut changed = hello.clone();
        match field {
            0 => changed.profile = ProtocolProfileId::from_bytes([0xff; 32]),
            1 => changed.role = SessionRole::Initiator,
            2 => changed.party.subject.user = alice.user,
            3 => changed.party.subject.device = alice.subject().device,
            _ => changed.party.endpoint = alice.genesis.device.endpoint,
        }
        assert!(
            kernel
                .prove_device_session(start(&kernel, &alice, &bob, &a, 0x91), &changed, &signer)
                .is_err()
        );
        assert_eq!(signer.calls.get(), 0);
    }
    assert!(matches!(
        kernel.prove_device_session(start(&kernel, &alice, &bob, &a, 0x91), &hello, &bob.device),
        Err(RuleError::WrongSubject)
    ));
    for result in [
        Err(CryptoError::EntropyUnavailable),
        Ok(Ed25519Signature::from_bytes([0; 64])),
    ] {
        let signer = Signer {
            device: &alice.device,
            calls: Cell::new(0),
            result,
        };
        assert!(matches!(
            kernel.prove_device_session(start(&kernel, &alice, &bob, &a, 0x91), &hello, &signer),
            Err(RuleError::Crypto(_))
        ));
        assert_eq!(signer.calls.get(), 1);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn peer_proof_cannot_be_reflected_replayed_relabelled_or_signed_for_another_purpose() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (kernel, _) = setup(&[&alice, &bob]);
    let a = connection(&alice, &bob, SessionRole::Initiator);
    let b = connection(&bob, &alice, SessionRole::Responder);
    let [first, peer] = pending(&kernel, [&alice, &bob], [&a, &b], 0x91);
    let proof = peer.proof().clone();
    let reflected = first.proof().clone();
    assert!(matches!(
        kernel.finish_device_session(first, &reflected),
        Err(RuleError::WrongScope)
    ));
    // Each mutation is correctly signed by the expected peer. Exact transcript
    // comparison, rather than signature validity alone, must reject all of them.
    for field in 0..11 {
        let [local, _] = pending(&kernel, [&alice, &bob], [&a, &b], 0x91);
        let mut changed = proof.clone();
        match field {
            0 => changed.transcript.profile = ProtocolProfileId::from_bytes([0xff; 32]),
            1 => changed.transcript.initiator.subject.user = bob.user,
            2 => changed.transcript.initiator.subject.device = bob.subject().device,
            3 => changed.transcript.initiator.endpoint = bob.genesis.device.endpoint,
            4 => changed.transcript.initiator.challenge[0] ^= 1,
            5 => changed.transcript.responder.subject.user = alice.user,
            6 => changed.transcript.responder.subject.device = alice.subject().device,
            7 => changed.transcript.responder.endpoint = alice.genesis.device.endpoint,
            8 => changed.transcript.responder.challenge[0] ^= 1,
            9 => changed.role = SessionRole::Initiator,
            _ => std::mem::swap(
                &mut changed.transcript.initiator,
                &mut changed.transcript.responder,
            ),
        }
        changed.signature = bob
            .device
            .sign_device(
                DeviceSigningPurpose::SessionAuthentication,
                &changed.body_bytes(),
            )
            .unwrap();
        assert!(
            matches!(
                kernel.finish_device_session(local, &changed),
                Err(RuleError::WrongScope)
            ),
            "field {field}"
        );
    }
    let [new, _] = pending(&kernel, [&alice, &bob], [&a, &b], 0x93);
    assert!(matches!(
        kernel.finish_device_session(new, &proof),
        Err(RuleError::WrongScope)
    ));
    for purpose in [
        DeviceSigningPurpose::LocalAuthentication,
        DeviceSigningPurpose::ContentFact,
    ] {
        let [local, _] = pending(&kernel, [&alice, &bob], [&a, &b], 0x91);
        let mut changed = proof.clone();
        changed.signature = bob
            .device
            .sign_device(purpose, &changed.body_bytes())
            .unwrap();
        assert!(matches!(
            kernel.finish_device_session(local, &changed),
            Err(RuleError::Crypto(CryptoError::InvalidSignature))
        ));
    }
    let [local, _] = pending(&kernel, [&alice, &bob], [&a, &b], 0x91);
    let mut changed = proof;
    changed.signature = alice
        .device
        .sign_device(
            DeviceSigningPurpose::SessionAuthentication,
            &changed.body_bytes(),
        )
        .unwrap();
    assert!(matches!(
        kernel.finish_device_session(local, &changed),
        Err(RuleError::Crypto(CryptoError::InvalidSignature))
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn every_handshake_stage_obeys_connection_lock_instance_and_participant_barriers() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    for disturbance in 0..7 {
        let (mut kernel, _) = setup(&[&alice, &bob]);
        let mut a = connection(&alice, &bob, SessionRole::Initiator);
        let b = connection(&bob, &alice, SessionRole::Responder);
        let unused = start(&kernel, &alice, &bob, &a, 0x91);
        let peer_hello = start(&kernel, &bob, &alice, &b, 0x92).hello().clone();
        let [unfinished, peer] = pending(&kernel, [&alice, &bob], [&a, &b], 0x91);
        let peer_proof = peer.proof().clone();
        let [ready, _] = pending(&kernel, [&alice, &bob], [&a, &b], 0x91);
        let ready = kernel.finish_device_session(ready, &peer_proof).unwrap();
        let mut notifications = [
            invalidation::Wait::new(unused.invalidated(), unused.invalidated()),
            invalidation::Wait::new(unfinished.invalidated(), unfinished.invalidated()),
            invalidation::Wait::new(ready.invalidated(), ready.invalidated()),
        ];
        match disturbance {
            0 => a.close(),
            1 => {
                kernel.lock().unwrap();
            }
            2 => {
                kernel.lock().unwrap();
                kernel.unlock(alice.subject(), &alice.device).unwrap();
            }
            3 => enroll(&mut kernel, &alice, 0x81),
            4 => enroll(&mut kernel, &bob, 0x82),
            5 => {
                kernel = Kernel::new(&mut Entropy(0xf1)).unwrap();
                kernel.add_identity(alice.identity()).unwrap();
                kernel.add_identity(bob.identity()).unwrap();
            }
            _ => drop(a.close_on_drop()),
        }
        for notification in &mut notifications {
            notification.check(true);
        }
        assert!(invalidation::ready(ready.invalidated()));
        let error = if disturbance == 1 {
            RuleError::Locked
        } else {
            RuleError::StaleGeneration
        };
        let signer = Signer {
            device: &alice.device,
            calls: Cell::new(0),
            result: Err(CryptoError::EntropyUnavailable),
        };
        assert!(
            matches!(kernel.prove_device_session(unused, &peer_hello, &signer), Err(e) if e == error)
        );
        assert_eq!(signer.calls.get(), 0);
        assert!(
            matches!(kernel.finish_device_session(unfinished, &peer_proof), Err(e) if e == error)
        );
        assert_eq!(kernel.check_device_session(&ready, &a), Err(error));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn unrelated_identity_changes_do_not_invalidate_session_but_retirement_does() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let carol = Actor::new(50);
    let (mut kernel, _) = setup(&[&alice, &bob, &carol]);
    let a = connection(&alice, &bob, SessionRole::Initiator);
    let b = connection(&bob, &alice, SessionRole::Responder);
    let [local, peer] = pending(&kernel, [&alice, &bob], [&a, &b], 0x91);
    let session = kernel.finish_device_session(local, peer.proof()).unwrap();
    let mut notification = invalidation::Wait::new(session.invalidated(), session.invalidated());
    enroll(&mut kernel, &carol, 0x83);
    notification.check(false);
    assert_eq!(kernel.check_device_session(&session, &a), Ok(bob.subject()));
    let second = DeviceSigningKey::generate(&mut Entropy(0x84)).unwrap();
    let manager =
        ManagementSigningKey::generate(ControlScope::User(bob.user), &mut Entropy(0x85)).unwrap();
    let retirement = user_record(
        &bob,
        bob.genesis.id(),
        DeviceChanges {
            enroll: vec![registration(bob.user, &second, 0x86)],
            retire: CanonicalSet::new(vec![bob.subject().device]),
            next_manager: Some(
                Appointment::new(
                    1,
                    Subject {
                        user: bob.user,
                        device: second.device_id(),
                    },
                    &manager,
                )
                .unwrap(),
            ),
        },
        0x87,
    );
    kernel.observe_user(&retirement).unwrap();
    notification.check(true);
    assert_eq!(
        kernel.check_device_session(&session, &a),
        Err(RuleError::StaleGeneration)
    );
    assert!(matches!(
        kernel.begin_device_session(
            &alice.caller(&kernel),
            &a,
            PROFILE,
            bob.subject(),
            &mut NoEntropy
        ),
        Err(RuleError::DeviceRetired)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn personal_devices_authenticate_without_any_domain_and_drop_closes_pending_state() {
    let alice = Actor::new(10);
    let second_key = DeviceSigningKey::generate(&mut Entropy(0x81)).unwrap();
    let mut kernel = Kernel::new(&mut Entropy(0xf0)).unwrap();
    kernel.add_identity(alice.identity()).unwrap();
    let registration = registration(alice.user, &second_key, 0x82);
    let peer = registration.subject;
    let peer_endpoint = registration.endpoint;
    kernel
        .observe_user(&user_record(
            &alice,
            alice.genesis.id(),
            DeviceChanges {
                enroll: vec![registration],
                retire: CanonicalSet::new(vec![]),
                next_manager: None,
            },
            0x83,
        ))
        .unwrap();
    let a = AuthenticatedConnection::new(
        alice.genesis.device.endpoint,
        peer_endpoint,
        SessionRole::Initiator,
    );
    let b = AuthenticatedConnection::new(
        peer_endpoint,
        alice.genesis.device.endpoint,
        SessionRole::Responder,
    );
    let first = kernel
        .begin_device_session(
            &alice.caller(&kernel),
            &a,
            PROFILE,
            peer,
            &mut Entropy(0x91),
        )
        .unwrap();
    let second = kernel
        .begin_device_session(
            &kernel.authenticate(peer, &second_key).unwrap(),
            &b,
            PROFILE,
            alice.subject(),
            &mut Entropy(0x92),
        )
        .unwrap();
    let peer_hello: DeviceSessionHello = second.hello().clone();
    let first_hello = first.hello().clone();
    let first = kernel
        .prove_device_session(first, &peer_hello, &alice.device)
        .unwrap();
    let second = kernel
        .prove_device_session(second, &first_hello, &second_key)
        .unwrap();
    let session = kernel.finish_device_session(first, second.proof()).unwrap();
    let mut notification = invalidation::Wait::new(session.invalidated(), session.invalidated());
    assert_eq!(kernel.check_device_session(&session, &a), Ok(peer));
    let pending = kernel
        .begin_device_session(
            &alice.caller(&kernel),
            &a,
            PROFILE,
            peer,
            &mut Entropy(0x93),
        )
        .unwrap();
    drop(a);
    notification.check(true);
    assert!(matches!(
        kernel.prove_device_session(pending, &peer_hello, &alice.device),
        Err(RuleError::StaleGeneration)
    ));
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn closing_during_signing_stops_other_handshakes_despite_temporary_connection_borrows() {
    struct ClosingSigner<'a> {
        kernel: &'a Kernel,
        device: &'a DeviceSigningKey,
        connection: &'a RefCell<Option<AuthenticatedConnection>>,
        pending: RefCell<Option<PendingDeviceSession>>,
        proof: DeviceSessionProof,
        drop_connection: bool,
    }
    impl DeviceSigner for ClosingSigner<'_> {
        fn device_id(&self) -> DeviceId {
            self.device.device_id()
        }
        fn sign_device(
            &self,
            purpose: DeviceSigningPurpose,
            body: &[u8],
        ) -> Result<Ed25519Signature, CryptoError> {
            if self.drop_connection {
                self.connection.borrow_mut().take();
            } else {
                self.connection.borrow_mut().as_mut().unwrap().close();
            }
            assert!(matches!(
                self.kernel
                    .finish_device_session(self.pending.borrow_mut().take().unwrap(), &self.proof),
                Err(RuleError::StaleGeneration)
            ));
            self.device.sign_device(purpose, body)
        }
    }
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let (kernel, _) = setup(&[&alice, &bob]);
    let b = connection(&bob, &alice, SessionRole::Responder);
    for drop_connection in [false, true] {
        let a = RefCell::new(Some(connection(&alice, &bob, SessionRole::Initiator)));
        let a_ref = a.borrow();
        let a_connection = a_ref.as_ref().unwrap();
        let [unfinished, peer] = pending(&kernel, [&alice, &bob], [a_connection, &b], 0x91);
        let outer = start(&kernel, &alice, &bob, a_connection, 0x93);
        let hello = start(&kernel, &bob, &alice, &b, 0x94).hello().clone();
        drop(a_ref);
        let signer = ClosingSigner {
            kernel: &kernel,
            device: &alice.device,
            connection: &a,
            pending: RefCell::new(Some(unfinished)),
            proof: peer.proof().clone(),
            drop_connection,
        };
        assert!(matches!(
            kernel.prove_device_session(outer, &hello, &signer),
            Err(RuleError::StaleGeneration)
        ));
        assert!(signer.pending.borrow().is_none());
    }
}
