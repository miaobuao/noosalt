use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Wake, Waker};

use protocol_crypto::{
    CryptoError, DeviceSigner, DeviceSigningKey, EntropySource, EntropyUnavailable, RecoverySigner,
    RecoverySigningPurpose,
};
use protocol_types::replication::{RecoverySessionProof, SessionRole};
use protocol_types::*;
use replica_kernel::identity::DeviceChanges;
use replica_kernel::replication::{AuthenticatedConnection, prove_recovery_session};
use replica_kernel::*;

use super::support::*;

fn enrollment(actor: &Actor) -> DeviceChanges {
    let device = DeviceSigningKey::generate(&mut Entropy(0x72)).unwrap();
    DeviceChanges {
        enroll: vec![registration(actor.user, &device, 0x73)],
        retire: CanonicalSet::new(vec![]),
        next_manager: None,
    }
}

fn kernel(actor: &Actor, seed: u8) -> Kernel {
    let mut kernel = Kernel::new(&mut Entropy(seed)).unwrap();
    kernel.add_identity(actor.identity()).unwrap();
    kernel
}

fn connection() -> AuthenticatedConnection {
    // Neither endpoint needs to be registered to a current device.
    AuthenticatedConnection::new(
        EndpointId::from_bytes([0xa1; 32]),
        EndpointId::from_bytes([0xa2; 32]),
        SessionRole::Responder,
    )
}

fn start(
    kernel: &Kernel,
    actor: &Actor,
    link: &AuthenticatedConnection,
    seed: u8,
) -> RecoverySessionStart {
    kernel
        .begin_recovery_session(link, PROFILE, actor.user, &mut Entropy(seed))
        .unwrap()
}

fn proof(start: &RecoverySessionStart, signer: &impl RecoverySigner) -> RecoverySessionProof {
    let mut proof = RecoverySessionProof {
        challenge: start.challenge().clone(),
        signature: Ed25519Signature::from_bytes([0; 64]),
    };
    proof.signature = signer
        .sign_recovery(
            RecoverySigningPurpose::SessionAuthentication,
            &proof.body_bytes(),
        )
        .unwrap();
    proof
}

fn ready(mut wait: RecoverySessionInvalidated) -> bool {
    Pin::new(&mut wait)
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_ready()
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn root_proof_binds_every_claim_and_consumes_failed_attempts() {
    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let kernel = kernel(&alice, 0xf0);
    let link = connection();
    for field in 0..9 {
        let start = start(&kernel, &alice, &link, 0x60);
        let wait = start.invalidated();
        let mut claim = proof(&start, &alice.root);
        match field {
            0 => claim.challenge.profile = ProtocolProfileId::from_bytes([9; 32]),
            1 => claim.challenge.user = bob.user,
            2 => claim.challenge.verifier = EndpointId::from_bytes([9; 32]),
            3 => claim.challenge.prover = EndpointId::from_bytes([9; 32]),
            4 => claim.challenge.verifier_role = SessionRole::Initiator,
            5 => claim.challenge.challenge = [9; 32],
            6 => claim.signature = proof(&start, &bob.root).signature,
            7 => {
                claim.signature = alice
                    .root
                    .sign_recovery(RecoverySigningPurpose::RecoverUser, &claim.body_bytes())
                    .unwrap()
            }
            _ => claim.signature = Ed25519Signature::from_bytes([0; 64]),
        }
        assert!(kernel.finish_recovery_session(start, &claim).is_err());
        assert!(ready(wait));
    }
    let old = start(&kernel, &alice, &link, 0x60);
    let old_proof = proof(&old, &alice.root);
    let session = kernel.finish_recovery_session(old, &old_proof).unwrap();
    assert_eq!(session.profile(), PROFILE);
    assert_eq!(
        kernel.check_recovery_session(&session, &link),
        Ok(alice.user)
    );
    assert_eq!(
        kernel.check_recovery_session(&session, &connection()),
        Err(RuleError::StaleGeneration)
    );
    let fresh = start(&kernel, &alice, &link, 0x61);
    assert!(kernel.finish_recovery_session(fresh, &old_proof).is_err());
    assert_eq!(
        kernel.check_recovery_user_control(&session, &link, bob.user, alice.genesis.id()),
        Err(RuleError::NotAuthorized)
    );
    assert_eq!(
        kernel.check_recovery_user_control(
            &session,
            &link,
            alice.user,
            UserControlId::from_object_id(ObjectId::from_bytes([0xff; 32]))
        ),
        Err(RuleError::NotAuthorized)
    );
}

#[derive(Default)]
struct Wakes(AtomicUsize);
impl Wake for Wakes {
    fn wake(self: Arc<Self>) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn qualifications_and_waits_expire_at_each_original_owner_boundary() {
    let alice = Actor::new(10);
    for boundary in 0..8 {
        let mut kernel = kernel(&alice, 0xf0);
        let mut link = connection();
        let attempt = start(&kernel, &alice, &link, 0x60);
        let mut wait = attempt.invalidated();
        let unpolled = attempt.invalidated();
        let wakes = Arc::<Wakes>::default();
        let waker = Waker::from(wakes.clone());
        assert!(
            Pin::new(&mut wait)
                .poll(&mut Context::from_waker(&waker))
                .is_pending()
        );
        drop(attempt.invalidated());
        if boundary == 0 {
            drop(attempt);
        } else if boundary == 1 {
            let other_kernel = self::kernel(&alice, 0xf1);
            let claim = proof(&attempt, &alice.root);
            assert!(matches!(
                other_kernel.finish_recovery_session(attempt, &claim),
                Err(RuleError::StaleGeneration)
            ));
        } else {
            let claim = proof(&attempt, &alice.root);
            let mut session = kernel.finish_recovery_session(attempt, &claim).unwrap();
            assert!(!ready(session.invalidated()));
            match boundary {
                2 => session.close(),
                3 => kernel.lock().unwrap(),
                4 => link.close(),
                5 => {
                    let record = user_record(&alice, alice.genesis.id(), enrollment(&alice), 1);
                    kernel.observe_user(&record).unwrap();
                }
                6 => drop(kernel),
                _ => drop(session),
            }
        }
        assert!(wakes.0.load(Ordering::Relaxed) > 0);
        assert!(ready(wait));
        assert!(ready(unpolled));
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn forked_identity_can_prove_its_root_and_read_both_branches() {
    let alice = Actor::new(10);
    let mut kernel = kernel(&alice, 0xf0);
    let link = connection();
    let first = user_record(&alice, alice.genesis.id(), enrollment(&alice), 1);
    let second = user_record(
        &alice,
        alice.genesis.id(),
        first.request.body.action.clone(),
        2,
    );
    let a = kernel.observe_user(&first).unwrap();
    let b = kernel.observe_user(&second).unwrap();
    assert!(kernel.authenticate(alice.subject(), &alice.device).is_err());
    let attempt = start(&kernel, &alice, &link, 0x60);
    let claim = proof(&attempt, &alice.root);
    let session = kernel.finish_recovery_session(attempt, &claim).unwrap();
    for control in [alice.genesis.id(), a, b] {
        assert_eq!(
            kernel.check_recovery_user_control(&session, &link, alice.user, control),
            Ok(())
        );
    }
}

struct NoEntropy;
impl EntropySource for NoEntropy {
    fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        panic!("rejected before entropy");
    }
}

struct ChallengeEntropy(Option<replica_kernel::replication::ConnectionCloseGuard>);
impl EntropySource for ChallengeEntropy {
    fn fill_256_bits(&mut self, _: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        drop(self.0.take());
        Err(EntropyUnavailable)
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn invalid_challenge_inputs_fail_before_entropy() {
    let alice = Actor::new(10);
    let mut kernel = kernel(&alice, 0xf0);
    let mut link = connection();
    assert!(matches!(
        kernel.begin_recovery_session(&link, PROFILE, alice.user, &mut ChallengeEntropy(None)),
        Err(RuleError::Crypto(
            protocol_crypto::CryptoError::EntropyUnavailable
        ))
    ));
    let closing = connection();
    let mut entropy = ChallengeEntropy(Some(closing.close_on_drop()));
    assert!(matches!(
        kernel.begin_recovery_session(&closing, PROFILE, alice.user, &mut entropy),
        Err(RuleError::StaleGeneration)
    ));
    assert!(
        kernel
            .begin_recovery_session(
                &link,
                PROFILE,
                UserId::from_bytes([0xff; 32]),
                &mut NoEntropy
            )
            .is_err()
    );
    let loopback = AuthenticatedConnection::new(
        EndpointId::from_bytes([1; 32]),
        EndpointId::from_bytes([1; 32]),
        SessionRole::Initiator,
    );
    assert!(
        kernel
            .begin_recovery_session(&loopback, PROFILE, alice.user, &mut NoEntropy)
            .is_err()
    );
    link.close();
    assert!(
        kernel
            .begin_recovery_session(&link, PROFILE, alice.user, &mut NoEntropy)
            .is_err()
    );
    kernel.lock().unwrap();
    assert!(
        kernel
            .begin_recovery_session(&connection(), PROFILE, alice.user, &mut NoEntropy)
            .is_err()
    );
}

struct NoRecoverySignature(UserId);
impl RecoverySigner for NoRecoverySignature {
    fn user_id(&self) -> UserId {
        self.0
    }

    fn sign_recovery(
        &self,
        _: RecoverySigningPurpose,
        _: &[u8],
    ) -> Result<Ed25519Signature, CryptoError> {
        panic!("invalid recovery challenge reached the root signer");
    }
}

struct BadRootSigner<'a, S>(&'a S);
impl<S: RecoverySigner> RecoverySigner for BadRootSigner<'_, S> {
    fn user_id(&self) -> UserId {
        self.0.user_id()
    }

    fn sign_recovery(
        &self,
        _: RecoverySigningPurpose,
        _: &[u8],
    ) -> Result<Ed25519Signature, CryptoError> {
        Ok(Ed25519Signature::from_bytes([0; 64]))
    }
}

#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
#[cfg_attr(not(target_arch = "wasm32"), test)]
fn prover_binds_connection_profile_and_root_without_needing_a_kernel_or_enrolled_device() {
    use protocol_crypto::ManagementSigningKey;
    use protocol_types::control::ControlScope;
    use replica_kernel::identity::DeviceRegistration;

    let alice = Actor::new(10);
    let bob = Actor::new(30);
    let mut kernel = kernel(&alice, 0xf0);
    let verifier_link = connection();
    let mut prover_link = AuthenticatedConnection::new(
        EndpointId::from_bytes([0xa2; 32]),
        EndpointId::from_bytes([0xa1; 32]),
        SessionRole::Initiator,
    );
    // Retire alice's original device while transferring management to a peer
    // device so no DeviceSession can be opened locally with alice's old device.
    let peer_device = DeviceSigningKey::generate(&mut Entropy(0x71)).unwrap();
    let peer_subject = Subject {
        user: alice.user,
        device: peer_device.device_id(),
    };
    let next_manager =
        ManagementSigningKey::generate(ControlScope::User(alice.user), &mut Entropy(0x72)).unwrap();
    let retire = user_record(
        &alice,
        alice.genesis.id(),
        DeviceChanges {
            enroll: vec![
                DeviceRegistration::sign(
                    alice.user,
                    EndpointId::from_bytes([0x73; 32]),
                    [0x74; 32],
                    &peer_device,
                )
                .unwrap(),
            ],
            retire: CanonicalSet::new(vec![alice.subject().device]),
            next_manager: Some(Appointment::new(1, peer_subject, &next_manager).unwrap()),
        },
        0x75,
    );
    let retired_head = kernel.observe_user(&retire).unwrap();
    assert!(kernel.authenticate(alice.subject(), &alice.device).is_err());
    let attempt = start(&kernel, &alice, &verifier_link, 0x60);
    let challenge = attempt.challenge().clone();
    let proof = prove_recovery_session(&prover_link, PROFILE, &challenge, &alice.root).unwrap();
    let session = kernel.finish_recovery_session(attempt, &proof).unwrap();
    assert_eq!(
        kernel.recovery_user_control_heads(&session, &verifier_link),
        Ok(CanonicalSet::new(vec![retired_head]))
    );

    // Every mismatched claim must reject before invoking the root signer.
    let no_sign = NoRecoverySignature(alice.user);
    for field in 0..5 {
        let mut wrong = challenge.clone();
        let expected = match field {
            0 => {
                wrong.profile = ProtocolProfileId::from_bytes([9; 32]);
                RuleError::WrongScope
            }
            1 => {
                wrong.user = bob.user;
                RuleError::WrongSubject
            }
            2 => {
                wrong.prover = EndpointId::from_bytes([9; 32]);
                RuleError::WrongScope
            }
            3 => {
                wrong.verifier = EndpointId::from_bytes([9; 32]);
                RuleError::WrongScope
            }
            _ => {
                wrong.verifier_role = SessionRole::Initiator;
                RuleError::WrongScope
            }
        };
        assert_eq!(
            prove_recovery_session(&prover_link, PROFILE, &wrong, &no_sign),
            Err(expected)
        );
    }
    let loopback = AuthenticatedConnection::new(
        EndpointId::from_bytes([1; 32]),
        EndpointId::from_bytes([1; 32]),
        SessionRole::Initiator,
    );
    assert_eq!(
        prove_recovery_session(&loopback, PROFILE, &challenge, &no_sign),
        Err(RuleError::WrongSubject)
    );
    assert!(matches!(
        prove_recovery_session(
            &prover_link,
            PROFILE,
            &challenge,
            &BadRootSigner(&alice.root)
        ),
        Err(RuleError::Crypto(CryptoError::InvalidSignature))
    ));
    // Closing the connection during signing fails closed after sign_recovery.
    struct CloseDuringSign<'a, S> {
        signer: &'a S,
        guard: std::cell::RefCell<Option<replica_kernel::replication::ConnectionCloseGuard>>,
    }
    impl<S: RecoverySigner> RecoverySigner for CloseDuringSign<'_, S> {
        fn user_id(&self) -> UserId {
            self.signer.user_id()
        }
        fn sign_recovery(
            &self,
            purpose: RecoverySigningPurpose,
            body: &[u8],
        ) -> Result<Ed25519Signature, CryptoError> {
            drop(self.guard.borrow_mut().take());
            self.signer.sign_recovery(purpose, body)
        }
    }
    let guard = prover_link.close_on_drop();
    assert_eq!(
        prove_recovery_session(
            &prover_link,
            PROFILE,
            &challenge,
            &CloseDuringSign {
                signer: &alice.root,
                guard: std::cell::RefCell::new(Some(guard)),
            },
        ),
        Err(RuleError::StaleGeneration)
    );
    prover_link.close();
    assert_eq!(
        prove_recovery_session(&prover_link, PROFILE, &challenge, &no_sign),
        Err(RuleError::StaleGeneration)
    );
}
