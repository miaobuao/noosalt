#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]
#![cfg(not(target_arch = "wasm32"))]

use identity_root::RecoveryPhrase;
use peer_workflows::{
    ApproverPairingPhase, EnrolleePairingOutcome, EnrolleePairingPhase, HostError, IntentError,
    LocalUserKeys, OutboxExecution, OutboxPhase, ResourceHost, ResourceSession,
};
use protocol_crypto::{
    CeremonySecret, DeviceSigningKey, DomainIndexKey, EntropySource, HpkeReceivingKey,
    ManagementSigningKey, RecoveryMaterialBinding, RecoveryMaterialCheck,
};
use protocol_types::control::ControlScope;
use protocol_types::replication::SessionRole;
use protocol_types::seal::HistorySealIndex;
use protocol_types::*;
use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal};
use replica_kernel::identity::{DeviceChanges, DeviceRegistration, UserGenesis};
use replica_kernel::replication::{
    AuthenticatedConnection, ManagementSubmitResponse, PairingApproverChallenge, PairingOfferV1,
    prove_pairing_enrollee,
};
use replica_kernel::{
    Appointment, ControlEvidence, ControlEvidenceKey, ControlTransition, DeviceSession, Kernel,
    Request, RuleError, SignedRequest, Subject,
};

use crate::support;
use crate::trace_replay;

use support::*;

const STORE_HOST: LocalStoreId = LocalStoreId::from_bytes([0x41; 32]);
const STORE_APPROVER: LocalStoreId = LocalStoreId::from_bytes([0x43; 32]);
const STORE_ENROLLEE: LocalStoreId = LocalStoreId::from_bytes([0x44; 32]);

const HOST_EP: EndpointId = EndpointId::from_bytes([0x51; 32]);
const APPROVER_EP: EndpointId = EndpointId::from_bytes([0x52; 32]);
const ENROLLEE_EP: EndpointId = EndpointId::from_bytes([0x53; 32]);

struct ScenarioFixture {
    id: i64,
    user: UserId,
    base_user_controls: usize,
    host_subject: Subject,
    approver_subject: Subject,
    ceremony: PairingCeremonyId,
    operation: OperationId,
    host_repo: TestRepository,
    approver_repo: TestRepository,
    enrollee_repo: TestRepository,
    tampered_secret: [u8; 32],
}

struct Fixtures {
    scenarios: [ScenarioFixture; 2],
}

fn clone_repo(repo: &TestRepository) -> TestRepository {
    let inner = repo.records.borrow().clone();
    TestRepository {
        records: std::rc::Rc::new(std::cell::RefCell::new(inner)),
    }
}

fn unlock_host(
    repo: TestRepository,
    store: LocalStoreId,
    subject: Subject,
    entropy: &mut impl EntropySource,
) -> ResourceHost<TestRepository> {
    let session = ResourceSession::open(repo, store, store_key(), entropy).unwrap();
    let mut host = ResourceHost::from_session(session);
    host.lock().unwrap();
    host.finish_lock(entropy).unwrap();
    let attempt = host.begin_unlock(subject).unwrap();
    host.complete_local_unlock(attempt, store_key(), entropy)
        .unwrap();
    host
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit protocol/kernel parameters avoid transient parameter structs"
)]
fn establish_device_session(
    local_kernel: &Kernel,
    local_subject: Subject,
    local_signing: &DeviceSigningKey,
    local_ep: EndpointId,
    peer_kernel: &Kernel,
    peer_subject: Subject,
    peer_signing: &DeviceSigningKey,
    peer_ep: EndpointId,
    entropy: &mut impl EntropySource,
) -> Result<
    (
        AuthenticatedConnection,
        DeviceSession,
        AuthenticatedConnection,
        DeviceSession,
    ),
    RuleError,
> {
    let local_caller = local_kernel.authenticate(local_subject, local_signing)?;
    let peer_caller = peer_kernel.authenticate(peer_subject, peer_signing)?;
    let init_conn = AuthenticatedConnection::new(local_ep, peer_ep, SessionRole::Initiator);
    let resp_conn = AuthenticatedConnection::new(peer_ep, local_ep, SessionRole::Responder);
    let init_start = local_kernel.begin_device_session(
        &local_caller,
        &init_conn,
        PROFILE,
        peer_subject,
        entropy,
    )?;
    let resp_start = peer_kernel.begin_device_session(
        &peer_caller,
        &resp_conn,
        PROFILE,
        local_subject,
        entropy,
    )?;
    let init_hello = init_start.hello().clone();
    let init_pending =
        local_kernel.prove_device_session(init_start, resp_start.hello(), local_signing)?;
    let resp_pending = peer_kernel.prove_device_session(resp_start, &init_hello, peer_signing)?;
    let init_proof = init_pending.proof().clone();
    let resp_proof = resp_pending.proof().clone();
    let init_session = local_kernel.finish_device_session(init_pending, &resp_proof)?;
    let resp_session = peer_kernel.finish_device_session(resp_pending, &init_proof)?;
    Ok((init_conn, init_session, resp_conn, resp_session))
}

fn user_control_count(session: &ResourceSession<TestRepository>, user: UserId) -> usize {
    let head = session
        .kernel()
        .unwrap()
        .identity(user)
        .unwrap()
        .current_control()
        .unwrap();
    session
        .local_control_evidence_closure([ControlEvidenceKey::User(user, head)])
        .unwrap()
        .unwrap()
        .len()
}

fn sync_user_controls(
    host_session: &ResourceSession<TestRepository>,
    target_session: &mut ResourceSession<TestRepository>,
    user: UserId,
    entropy: &mut impl EntropySource,
) {
    let head = host_session
        .kernel()
        .unwrap()
        .identity(user)
        .unwrap()
        .current_control()
        .unwrap();
    let controls = host_session
        .local_control_evidence_closure([ControlEvidenceKey::User(user, head)])
        .unwrap()
        .unwrap();
    for evidence in controls {
        let transition = match evidence {
            ControlEvidence::UserGenesis(genesis) => {
                if target_session.kernel().unwrap().identity(user).is_ok() {
                    continue;
                }
                ControlTransition::InitializeUser {
                    genesis,
                    expected_user: user,
                    expected_profile: IDENTITY_PROFILE,
                }
            }
            ControlEvidence::UserControl(record) => {
                let id = UserControlId::from_object_id(record.object_id());
                if target_session
                    .kernel()
                    .unwrap()
                    .identity(user)
                    .is_ok_and(|identity| identity.has_control(id))
                {
                    continue;
                }
                ControlTransition::ObserveUser(record)
            }
            ControlEvidence::UserRecovery(recovery) => {
                let id = recovery.id();
                if target_session
                    .kernel()
                    .unwrap()
                    .identity(user)
                    .is_ok_and(|identity| identity.has_control(id))
                {
                    continue;
                }
                ControlTransition::RecoverUser(recovery)
            }
            _ => continue,
        };
        target_session.apply_control(transition, entropy).unwrap();
    }
}

fn sync_domain_controls_and_materials(
    host_session: &ResourceSession<TestRepository>,
    target_session: &mut ResourceSession<TestRepository>,
    target_caller: &replica_kernel::Caller,
    domain: AccessDomainId,
    entropy: &mut impl EntropySource,
) {
    let head = host_session
        .kernel()
        .unwrap()
        .authority(domain)
        .unwrap()
        .current_control()
        .unwrap();
    let controls = host_session
        .local_control_evidence_closure([ControlEvidenceKey::Domain(domain, head)])
        .unwrap()
        .unwrap();
    for evidence in controls {
        match evidence {
            ControlEvidence::DomainGenesis(genesis) => {
                if target_session.kernel().unwrap().authority(domain).is_err() {
                    target_session
                        .apply_control(ControlTransition::CreateDomain(genesis), entropy)
                        .unwrap();
                }
            }
            ControlEvidence::DomainControl(record) => {
                let id = DomainControlId::from_object_id(record.object_id());
                if !target_session
                    .kernel()
                    .unwrap()
                    .authority(domain)
                    .unwrap()
                    .has_control(id)
                {
                    target_session
                        .apply_control(ControlTransition::ObserveDomain(record), entropy)
                        .unwrap();
                }
                if !target_session
                    .kernel()
                    .unwrap()
                    .authority(domain)
                    .unwrap()
                    .is_control_ready(id)
                    .unwrap()
                {
                    target_session
                        .finish_domain(domain, id, &HistorySealIndex::empty(domain), entropy)
                        .unwrap();
                }
            }
            _ => {}
        }
    }
    target_session
        .reconcile_domain_materials(target_caller, domain, entropy)
        .unwrap();
    target_session
        .open_crypto_ready(target_caller, domain)
        .unwrap();
}

fn build_host_with_domain(
    seed: u8,
    entropy: &mut Entropy,
) -> (
    UserId,
    Subject,
    TestRepository,
    ResourceHost<TestRepository>,
) {
    let repo = TestRepository::default();
    let root = RecoveryPhrase::generate(entropy).unwrap();
    let user = root.user_id();
    let device = DeviceSigningKey::generate(entropy).unwrap();
    let receiving = HpkeReceivingKey::generate(entropy).unwrap();
    let manager = ManagementSigningKey::generate(ControlScope::User(user), entropy).unwrap();
    let registration =
        DeviceRegistration::sign(user, HOST_EP, receiving.public_key(), &device).unwrap();
    let subject = registration.subject;
    let genesis = UserGenesis::sign(
        IDENTITY_PROFILE,
        registration,
        Appointment::new(0, subject, &manager).unwrap(),
        root.recovery_public_key(),
        &root,
    )
    .unwrap();
    let verified = root
        .verify_recovery_material(
            &RecoveryMaterialCheck::new(
                RecoveryMaterialBinding {
                    user,
                    profile: IDENTITY_PROFILE,
                    public_key: root.recovery_public_key(),
                },
                entropy,
            )
            .unwrap(),
        )
        .unwrap();

    let mut session =
        ResourceSession::create(repo.clone(), STORE_HOST, store_key(), entropy).unwrap();
    session
        .initialize_user_with_keys(
            &genesis,
            user,
            IDENTITY_PROFILE,
            LocalUserKeys {
                signing: &device,
                receiving: &receiving,
                management: &manager,
            },
            &verified,
            entropy,
        )
        .unwrap();
    let caller = session
        .kernel()
        .unwrap()
        .authenticate(subject, &device)
        .unwrap();
    let domain_idx = DomainIndexKey::generate(DOMAIN, entropy).unwrap();
    let domain_mgr = ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), entropy).unwrap();
    let owner_ref = session
        .kernel()
        .unwrap()
        .identity(user)
        .unwrap()
        .current_device(subject.device)
        .unwrap()
        .reference();
    let domain_gen = DomainGenesis::sign(
        DOMAIN,
        owner_ref,
        Appointment::new(0, subject, &domain_mgr).unwrap(),
        owner_ref,
        domain_idx.commitment(),
        IntentNonce::from_bytes([seed; 32]),
        &device,
    )
    .unwrap();
    session
        .apply_control(
            ControlTransition::CreateDomain(Box::new(domain_gen)),
            entropy,
        )
        .unwrap();
    session
        .cache_local_private_key(&caller, &domain_mgr, entropy)
        .unwrap();
    let prepared = session
        .kernel()
        .unwrap()
        .prepare_key_distribution(
            &caller,
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([seed.wrapping_add(1); 32]),
            &domain_idx,
            entropy,
        )
        .unwrap();
    let req = SignedRequest::sign(
        Request {
            scope: ControlScope::Domain(DOMAIN),
            predecessor: session
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .current_control()
                .unwrap(),
            term: 0,
            requester: owner_ref,
            nonce: IntentNonce::from_bytes([seed.wrapping_add(2); 32]),
            action: DomainProposal {
                change: DomainChange::RotateSecret {
                    distribution: Box::new(prepared.distribution().clone()),
                },
                seal: HistorySealIndex::empty(DOMAIN).commitment(),
            },
        },
        &device,
    )
    .unwrap();
    let record = session
        .issue_domain_control(&caller, req, &domain_mgr, entropy)
        .unwrap();
    session
        .finish_domain(
            DOMAIN,
            DomainControlId::from_object_id(record.object_id()),
            &HistorySealIndex::empty(DOMAIN),
            entropy,
        )
        .unwrap();
    session
        .cache_current_phase_secret_with_stored_key(&caller, DOMAIN, entropy)
        .unwrap();
    session
        .cache_current_domain_index_key_with_stored_key(&caller, DOMAIN, entropy)
        .unwrap();
    drop(session);
    let host = unlock_host(repo.clone(), STORE_HOST, subject, entropy);
    (user, subject, repo, host)
}

impl Fixtures {
    fn new() -> Self {
        let mut entropy = Entropy(0x10);

        // Scenario 0: Approver == Host
        let scenario0 = {
            let (user, host_subject, host_repo, mut host_wrap) =
                build_host_with_domain(0x20, &mut entropy);
            let offer = host_wrap
                .with_local_device(|session, caller, _| {
                    session.create_pairing_offer(caller, PROFILE, HOST_EP, &mut entropy)
                })
                .unwrap();
            let enrollee_repo = TestRepository::default();
            let mut enrollee_session = ResourceSession::create(
                enrollee_repo.clone(),
                STORE_ENROLLEE,
                store_key(),
                &mut entropy,
            )
            .unwrap();
            enrollee_session
                .begin_enrollee_pairing(&offer, ENROLLEE_EP, &mut entropy)
                .unwrap();
            let ceremony = offer.ceremony;
            let base_user_controls = user_control_count(host_wrap.session().unwrap(), user);
            ScenarioFixture {
                id: 0,
                user,
                base_user_controls,
                host_subject,
                approver_subject: host_subject,
                ceremony,
                operation: OperationId::for_pairing_enrollment(ceremony),
                host_repo,
                approver_repo: TestRepository::default(),
                enrollee_repo,
                tampered_secret: [0xee; 32],
            }
        };

        // Scenario 1: Approver != Host
        let scenario1 = {
            let (user, host_subject, host_repo, mut host_wrap) =
                build_host_with_domain(0x60, &mut entropy);
            let bootstrap_offer = host_wrap
                .with_local_device(|session, caller, _| {
                    session.create_pairing_offer(caller, PROFILE, HOST_EP, &mut entropy)
                })
                .unwrap();

            let approver_repo = TestRepository::default();
            let mut approver_session = ResourceSession::create(
                approver_repo.clone(),
                STORE_APPROVER,
                store_key(),
                &mut entropy,
            )
            .unwrap();
            approver_session
                .begin_enrollee_pairing(&bootstrap_offer, APPROVER_EP, &mut entropy)
                .unwrap();
            let hello_b = approver_session.enrollee_pairing_hello().unwrap();
            let ch_b = host_wrap
                .with_local_device(|session, caller, _| {
                    session.begin_approver_pairing_challenge(
                        caller,
                        bootstrap_offer.ceremony,
                        &hello_b,
                        &mut entropy,
                    )
                })
                .unwrap();
            let conn_b = AuthenticatedConnection::new(APPROVER_EP, HOST_EP, SessionRole::Initiator);
            let conn_a = AuthenticatedConnection::new(HOST_EP, APPROVER_EP, SessionRole::Responder);
            let (t_b, proof_b) = approver_session
                .prove_enrollee_pairing(&conn_b, &ch_b)
                .unwrap();
            let ap_proof_b = host_wrap
                .with_local_device(|session, caller, _| {
                    session.verify_approver_pairing_enrollee(
                        caller,
                        &conn_a,
                        bootstrap_offer.ceremony,
                        &proof_b,
                        &mut entropy,
                    )
                })
                .unwrap();
            approver_session
                .verify_enrollee_pairing_approver(&conn_b, &t_b, &ap_proof_b, &mut entropy)
                .unwrap();
            host_wrap
                .with_local_device(|session, caller, _| {
                    session.approve_pairing_ceremony(
                        caller,
                        bootstrap_offer.ceremony,
                        IntentNonce::from_bytes([0x63; 32]),
                        &mut entropy,
                    )
                })
                .unwrap();
            let poll_b = host_wrap
                .with_local_device(|session, caller, _| {
                    session.pairing_poll_response(caller, bootstrap_offer.ceremony)
                })
                .unwrap();
            let EnrolleePairingOutcome::Enrolled(approver_subject) = approver_session
                .apply_enrollee_pairing_poll(poll_b, &mut entropy)
                .unwrap()
            else {
                panic!("Device B should enroll");
            };
            drop(approver_session);
            let mut approver_wrap = unlock_host(
                approver_repo.clone(),
                STORE_APPROVER,
                approver_subject,
                &mut entropy,
            );

            let offer = approver_wrap
                .with_local_device(|session, caller, _| {
                    session.create_pairing_offer(caller, PROFILE, APPROVER_EP, &mut entropy)
                })
                .unwrap();

            let enrollee_repo = TestRepository::default();
            let mut enrollee_session = ResourceSession::create(
                enrollee_repo.clone(),
                STORE_ENROLLEE,
                store_key(),
                &mut entropy,
            )
            .unwrap();
            enrollee_session
                .begin_enrollee_pairing(&offer, ENROLLEE_EP, &mut entropy)
                .unwrap();
            let ceremony = offer.ceremony;
            let base_user_controls = user_control_count(host_wrap.session().unwrap(), user);
            ScenarioFixture {
                id: 1,
                user,
                base_user_controls,
                host_subject,
                approver_subject,
                ceremony,
                operation: OperationId::for_pairing_enrollment(ceremony),
                host_repo,
                approver_repo,
                enrollee_repo,
                tampered_secret: [0xee; 32],
            }
        };

        Self {
            scenarios: [scenario0, scenario1],
        }
    }
}

struct Replay {
    entropy: Entropy,
    host_repo: TestRepository,
    host: ResourceHost<TestRepository>,
    approver_repo: TestRepository,
    approver: Option<ResourceHost<TestRepository>>,
    approver_retired: Option<ResourceSession<TestRepository>>,
    enrollee_repo: TestRepository,
    enrollee_session: ResourceSession<TestRepository>,
    space_access: bool,
    last_result: i64,
}

impl Replay {
    fn new(scenario: &ScenarioFixture) -> Self {
        let mut entropy = Entropy(0x90);
        let host_repo = clone_repo(&scenario.host_repo);
        let host = unlock_host(
            host_repo.clone(),
            STORE_HOST,
            scenario.host_subject,
            &mut entropy,
        );
        let (approver_repo, approver) = if scenario.id == 0 {
            (clone_repo(&scenario.host_repo), None)
        } else {
            let repo = clone_repo(&scenario.approver_repo);
            let h = unlock_host(
                repo.clone(),
                STORE_APPROVER,
                scenario.approver_subject,
                &mut entropy,
            );
            (repo, Some(h))
        };
        let enrollee_repo = clone_repo(&scenario.enrollee_repo);
        let enrollee_session = ResourceSession::open(
            enrollee_repo.clone(),
            STORE_ENROLLEE,
            store_key(),
            &mut entropy,
        )
        .unwrap();
        Self {
            entropy,
            host_repo,
            host,
            approver_repo,
            approver,
            approver_retired: None,
            enrollee_repo,
            enrollee_session,
            space_access: false,
            last_result: -1,
        }
    }

    fn approver_host_mut(&mut self) -> &mut ResourceHost<TestRepository> {
        self.approver.as_mut().unwrap_or(&mut self.host)
    }

    fn approver_session(&self) -> &ResourceSession<TestRepository> {
        if let Some(session) = &self.approver_retired {
            session
        } else if let Some(host) = &self.approver {
            host.session().unwrap()
        } else {
            self.host.session().unwrap()
        }
    }

    fn approver_is_retired_locally(&self, scenario: &ScenarioFixture) -> bool {
        self.approver_session()
            .kernel()
            .unwrap()
            .identity(scenario.user)
            .unwrap()
            .current_device(scenario.approver_subject.device)
            .is_err()
    }

    fn approver_endpoint(scenario: &ScenarioFixture) -> EndpointId {
        if scenario.id == 0 {
            HOST_EP
        } else {
            APPROVER_EP
        }
    }

    fn apply(&mut self, scenario: &ScenarioFixture, event: [i64; 4]) {
        let approver_ep = Self::approver_endpoint(scenario);
        let ceremony = scenario.ceremony;
        let op_id = scenario.operation;
        let step_nonce = IntentNonce::from_bytes([0xaa; 32]);
        let mut entropy = Entropy(self.entropy.0);

        match event[0] {
            1 => {
                let mode = event[1];
                if self.approver_is_retired_locally(scenario) {
                    self.last_result = 0;
                    self.entropy = entropy;
                    return;
                }
                let phase = self
                    .approver_host_mut()
                    .with_local_device(|session, caller, _| {
                        Ok(session.approver_pairing_status(caller, ceremony)?.phase)
                    })
                    .unwrap();

                if mode == 1 {
                    let Ok(hello) = self.enrollee_session.enrollee_pairing_hello() else {
                        self.last_result = 0;
                        self.entropy = entropy;
                        return;
                    };
                    let ch = if phase == ApproverPairingPhase::Rejected {
                        PairingApproverChallenge {
                            ceremony,
                            approver_endpoint: approver_ep,
                            approver_challenge: [0x77; 32],
                        }
                    } else {
                        self.approver_host_mut()
                            .with_local_device(|session, caller, _| {
                                session.begin_approver_pairing_challenge(
                                    caller,
                                    ceremony,
                                    &hello,
                                    &mut entropy,
                                )
                            })
                            .unwrap()
                    };
                    let bad_offer = self
                        .approver_host_mut()
                        .with_local_device(|session, _, signer| {
                            let approver_ref = session
                                .kernel()?
                                .identity(scenario.user)?
                                .current_device(scenario.approver_subject.device)?
                                .reference();
                            Ok(PairingOfferV1::sign(
                                CeremonySecret::from_bytes(scenario.tampered_secret),
                                PROFILE,
                                IDENTITY_PROFILE,
                                scenario.user,
                                approver_ref,
                                approver_ep,
                                signer,
                            )?)
                        })
                        .unwrap();
                    let conn_init = AuthenticatedConnection::new(
                        ENROLLEE_EP,
                        approver_ep,
                        SessionRole::Initiator,
                    );
                    let conn_resp = AuthenticatedConnection::new(
                        approver_ep,
                        ENROLLEE_EP,
                        SessionRole::Responder,
                    );
                    let k = DeviceSigningKey::generate(&mut entropy).unwrap();
                    let bad_reg =
                        DeviceRegistration::sign(scenario.user, ENROLLEE_EP, [0x19; 32], &k)
                            .unwrap();
                    let bad_hello = replica_kernel::replication::PairingEnrolleeHello {
                        ceremony: bad_offer.ceremony,
                        protocol_profile: PROFILE,
                        identity_profile: IDENTITY_PROFILE,
                        user: scenario.user,
                        approver: bad_offer.approver,
                        registration: bad_reg,
                        enrollee_challenge: [0x33; 32],
                    };
                    let mut bad_ch = ch;
                    bad_ch.ceremony = bad_offer.ceremony;
                    let bad_proof =
                        prove_pairing_enrollee(&conn_init, &bad_offer, &bad_hello, &bad_ch, &k)
                            .unwrap();
                    assert!(
                        self.approver_host_mut()
                            .with_local_device(|session, caller, _| {
                                session.verify_approver_pairing_enrollee(
                                    caller,
                                    &conn_resp,
                                    ceremony,
                                    &bad_proof,
                                    &mut entropy,
                                )
                            })
                            .is_err()
                    );
                    self.last_result = 0;
                    self.entropy = entropy;
                    return;
                }

                if !matches!(
                    phase,
                    ApproverPairingPhase::Offered | ApproverPairingPhase::Challenged
                ) {
                    self.last_result = 0;
                    return;
                }
                let hello = self.enrollee_session.enrollee_pairing_hello().unwrap();
                let ch = self
                    .approver_host_mut()
                    .with_local_device(|session, caller, _| {
                        session.begin_approver_pairing_challenge(
                            caller,
                            ceremony,
                            &hello,
                            &mut entropy,
                        )
                    })
                    .unwrap();
                let conn_init =
                    AuthenticatedConnection::new(ENROLLEE_EP, approver_ep, SessionRole::Initiator);
                let conn_resp =
                    AuthenticatedConnection::new(approver_ep, ENROLLEE_EP, SessionRole::Responder);
                let (transcript, enrollee_proof) = self
                    .enrollee_session
                    .prove_enrollee_pairing(&conn_init, &ch)
                    .unwrap();
                let approver_proof = self
                    .approver_host_mut()
                    .with_local_device(|session, caller, _| {
                        session.verify_approver_pairing_enrollee(
                            caller,
                            &conn_resp,
                            ceremony,
                            &enrollee_proof,
                            &mut entropy,
                        )
                    })
                    .unwrap();
                self.enrollee_session
                    .verify_enrollee_pairing_approver(
                        &conn_init,
                        &transcript,
                        &approver_proof,
                        &mut entropy,
                    )
                    .unwrap();
                self.last_result = 1;
            }
            2 => {
                let mode = event[1];
                if self.approver_is_retired_locally(scenario) {
                    self.last_result = 0;
                    self.entropy = entropy;
                    return;
                }
                if mode == 1 {
                    let phase = self
                        .approver_host_mut()
                        .with_local_device(|session, caller, _| {
                            Ok(session.approver_pairing_status(caller, ceremony)?.phase)
                        })
                        .unwrap();
                    if matches!(
                        phase,
                        ApproverPairingPhase::Offered
                            | ApproverPairingPhase::Challenged
                            | ApproverPairingPhase::Rejected
                    ) {
                        assert!(
                            self.approver_host_mut()
                                .with_local_device(|session, caller, _| {
                                    session.approve_pairing_ceremony(
                                        caller,
                                        ceremony,
                                        step_nonce,
                                        &mut entropy,
                                    )
                                })
                                .is_err()
                        );
                    }
                    self.last_result = 0;
                    return;
                }
                let res = self
                    .approver_host_mut()
                    .with_local_device(|session, caller, _| {
                        session.approve_pairing_ceremony(caller, ceremony, step_nonce, &mut entropy)
                    });
                self.last_result = match res {
                    Ok(_) => 1,
                    Err(_) => 0,
                };
            }
            3 => {
                self.approver_host_mut()
                    .with_local_device(|session, caller, _| {
                        session.reject_pairing_ceremony(caller, ceremony, &mut entropy)
                    })
                    .unwrap();
                self.last_result = 1;
            }
            4 => {
                let extra_k = DeviceSigningKey::generate(&mut entropy).unwrap();
                let extra_r = HpkeReceivingKey::generate(&mut entropy).unwrap();
                let extra_reg = DeviceRegistration::sign(
                    scenario.user,
                    EndpointId::from_bytes([0x99; 32]),
                    extra_r.public_key(),
                    &extra_k,
                )
                .unwrap();
                let adv_id = OperationId::from_bytes([0x7a; 32]);
                let adv_nonce = IntentNonce::from_bytes([0x7b; 32]);
                let outcome = self
                    .host
                    .with_local_device(|session, caller, _| {
                        session.execute_or_enqueue_user_changes(
                            caller,
                            adv_id,
                            PROFILE,
                            DeviceChanges {
                                enroll: vec![extra_reg],
                                retire: CanonicalSet::new(Vec::new()),
                                next_manager: None,
                            },
                            adv_nonce,
                            &mut entropy,
                        )
                    })
                    .unwrap();
                assert!(matches!(outcome, OutboxExecution::Executed(_)));
                self.last_result = 1;
            }
            5 => {
                let submit_req =
                    match self
                        .approver_host_mut()
                        .with_local_device(|session, caller, _| {
                            session.prepare_outbox_submission(caller, op_id, &mut entropy)
                        }) {
                        Ok(Some(req)) => req,
                        Ok(None) => {
                            self.last_result = 1;
                            self.entropy = entropy;
                            return;
                        }
                        Err(HostError::Session(IntentError::OutboxRejected)) => {
                            self.last_result = 0;
                            self.entropy = entropy;
                            return;
                        }
                        Err(other) => panic!("unexpected prepare error: {other:?}"),
                    };

                let host_ref = &mut self.host;
                let approver_ref = self.approver.as_mut().unwrap();
                let response = host_ref
                    .with_local_device(|host_sess, host_caller, host_key| {
                        approver_ref
                            .with_local_device(|app_sess, _, app_key| {
                                let link = establish_device_session(
                                    app_sess.kernel()?,
                                    scenario.approver_subject,
                                    app_key,
                                    APPROVER_EP,
                                    host_sess.kernel()?,
                                    scenario.host_subject,
                                    host_key,
                                    HOST_EP,
                                    &mut entropy,
                                );
                                match link {
                                    Ok((_, _, rc, rs)) => host_sess.receive_management_request(
                                        host_caller,
                                        &rs,
                                        &rc,
                                        IDENTITY_PROFILE,
                                        PROFILE,
                                        submit_req,
                                        1_000_000,
                                        &mut entropy,
                                    ),
                                    Err(
                                        RuleError::DeviceRetired
                                        | RuleError::NotAuthorized
                                        | RuleError::StaleGeneration,
                                    ) => Ok(ManagementSubmitResponse::Rejected),
                                    Err(other) => Err(other.into()),
                                }
                            })
                            .map_err(|e| match e {
                                HostError::Session(ie) => ie,
                                other => panic!("inner error: {other:?}"),
                            })
                    })
                    .unwrap();

                let status = self
                    .approver_host_mut()
                    .with_local_device(|session, caller, _| {
                        session.apply_outbox_response(caller, op_id, response.clone(), &mut entropy)
                    })
                    .unwrap();
                self.last_result = match response {
                    ManagementSubmitResponse::AcceptedUser(_) => {
                        assert_eq!(status.phase, OutboxPhase::Completed);
                        1
                    }
                    ManagementSubmitResponse::StaleUser { .. } => {
                        assert_eq!(status.phase, OutboxPhase::NeedsResync);
                        2
                    }
                    ManagementSubmitResponse::Rejected => {
                        assert_eq!(status.phase, OutboxPhase::FailedClosed);
                        0
                    }
                    other => panic!("unexpected management response: {other:?}"),
                };
            }
            6 => {
                let approver_sess = if let Some(sess) = self.approver_retired.as_mut() {
                    sess
                } else {
                    self.approver.as_mut().unwrap().session_mut().unwrap()
                };
                sync_user_controls(
                    self.host.session().unwrap(),
                    approver_sess,
                    scenario.user,
                    &mut entropy,
                );
                let prev_phase = approver_sess
                    .outbox_entry_status(op_id)
                    .unwrap()
                    .map(|s| s.phase);
                approver_sess.reconcile_outbox(&mut entropy).unwrap();
                let next_phase = approver_sess
                    .outbox_entry_status(op_id)
                    .unwrap()
                    .map(|s| s.phase);
                if matches!(
                    prev_phase,
                    Some(OutboxPhase::Prepared | OutboxPhase::NeedsResync)
                ) && next_phase == Some(OutboxPhase::FailedClosed)
                {
                    self.last_result = 0;
                } else if !self.approver_is_retired_locally(scenario)
                    && matches!(
                        next_phase,
                        Some(OutboxPhase::Prepared | OutboxPhase::NeedsResync)
                    )
                {
                    let res = self
                        .approver_host_mut()
                        .with_local_device(|session, caller, _| {
                            session.prepare_outbox_submission(caller, op_id, &mut entropy)
                        });
                    self.last_result = match res {
                        Ok(_) => 1,
                        Err(HostError::Session(IntentError::OutboxRejected)) => 0,
                        Err(other) => panic!("unexpected rebase error: {other:?}"),
                    };
                } else {
                    self.last_result = 1;
                }
            }
            7 => {
                let ret_id = OperationId::from_bytes([0x8c; 32]);
                let ret_nonce = IntentNonce::from_bytes([0x8d; 32]);
                let outcome = self
                    .host
                    .with_local_device(|session, caller, _| {
                        session.execute_or_enqueue_user_changes(
                            caller,
                            ret_id,
                            PROFILE,
                            DeviceChanges {
                                enroll: Vec::new(),
                                retire: CanonicalSet::new(vec![scenario.approver_subject.device]),
                                next_manager: None,
                            },
                            ret_nonce,
                            &mut entropy,
                        )
                    })
                    .unwrap();
                assert!(matches!(outcome, OutboxExecution::Executed(_)));
                self.last_result = 1;
            }
            8 => {
                let response = self
                    .approver_session()
                    .pairing_ceremony_poll_response(ceremony)
                    .unwrap();
                let was_enrolled = self
                    .enrollee_session
                    .enrollee_pairing_status()
                    .unwrap()
                    .unwrap()
                    .phase
                    == EnrolleePairingPhase::Enrolled;
                let outcome = self
                    .enrollee_session
                    .apply_enrollee_pairing_poll(response, &mut entropy)
                    .unwrap();
                match outcome {
                    EnrolleePairingOutcome::Enrolled(enrollee_subject) => {
                        if !was_enrolled || !self.space_access {
                            let mut enrollee_host = unlock_host(
                                self.enrollee_repo.clone(),
                                STORE_ENROLLEE,
                                enrollee_subject,
                                &mut entropy,
                            );
                            let host_sess = self.host.session().unwrap();
                            enrollee_host
                                .with_local_device(|enr_sess, enr_caller, _| {
                                    sync_domain_controls_and_materials(
                                        host_sess,
                                        enr_sess,
                                        enr_caller,
                                        DOMAIN,
                                        &mut entropy,
                                    );
                                    Ok(())
                                })
                                .unwrap();
                            drop(enrollee_host);
                            self.enrollee_session = ResourceSession::open(
                                self.enrollee_repo.clone(),
                                STORE_ENROLLEE,
                                store_key(),
                                &mut entropy,
                            )
                            .unwrap();
                            self.space_access = true;
                        }
                        self.last_result = 1;
                    }
                    EnrolleePairingOutcome::PendingApproval
                    | EnrolleePairingOutcome::PendingManagementHost { .. } => {
                        self.last_result = 2;
                    }
                    EnrolleePairingOutcome::Rejected => {
                        self.last_result = 3;
                    }
                }
            }
            9 => {
                self.host = unlock_host(
                    self.host_repo.clone(),
                    STORE_HOST,
                    scenario.host_subject,
                    &mut entropy,
                );
                if scenario.id == 1 {
                    let sess = ResourceSession::open(
                        self.approver_repo.clone(),
                        STORE_APPROVER,
                        store_key(),
                        &mut entropy,
                    )
                    .unwrap();
                    let active = sess
                        .kernel()
                        .unwrap()
                        .identity(scenario.user)
                        .unwrap()
                        .current_device(scenario.approver_subject.device)
                        .is_ok();
                    if active {
                        drop(sess);
                        self.approver_retired = None;
                        self.approver = Some(unlock_host(
                            self.approver_repo.clone(),
                            STORE_APPROVER,
                            scenario.approver_subject,
                            &mut entropy,
                        ));
                    } else {
                        self.approver = None;
                        self.approver_retired = Some(sess);
                    }
                }
                self.enrollee_session = ResourceSession::open(
                    self.enrollee_repo.clone(),
                    STORE_ENROLLEE,
                    store_key(),
                    &mut entropy,
                )
                .unwrap();
                self.last_result = 1;
            }
            other => panic!("unknown conformance action {other}"),
        }
        self.entropy = entropy;
    }

    fn observation(&self, scenario: &ScenarioFixture) -> [i64; 12] {
        let approver = self.approver_session();
        let approver_status = approver
            .pairing_ceremony_status(scenario.ceremony)
            .unwrap()
            .unwrap();
        let handshake = i64::from(approver_status.verified);
        let approval = match approver_status.phase {
            ApproverPairingPhase::Approved => 1,
            ApproverPairingPhase::Rejected => 2,
            _ => 0,
        };

        let host_sess = self.host.session().unwrap();
        let host_identity = host_sess.kernel().unwrap().identity(scenario.user).unwrap();
        let approver_active = host_identity
            .current_device(scenario.approver_subject.device)
            .is_ok();
        let host_head = i64::try_from(
            user_control_count(host_sess, scenario.user) - scenario.base_user_controls + 1,
        )
        .unwrap();
        let sync_head = i64::try_from(
            user_control_count(approver, scenario.user) - scenario.base_user_controls + 1,
        )
        .unwrap();

        let enrollee_state = self
            .enrollee_session
            .enrollee_pairing_status()
            .unwrap()
            .unwrap();
        let enrolled = host_identity
            .current_device(enrollee_state.local_subject.device)
            .is_ok();

        let outbox = if scenario.id == 0 {
            if approval == 1 { 3 } else { 0 }
        } else {
            match approver
                .outbox_entry_status(scenario.operation)
                .unwrap()
                .map(|o| o.phase)
            {
                None => 0,
                Some(OutboxPhase::Prepared) => 1,
                Some(OutboxPhase::NeedsResync) => 2,
                Some(OutboxPhase::Completed) => 3,
                Some(OutboxPhase::FailedClosed) => 4,
                Some(OutboxPhase::Rejected(_)) => 5,
            }
        };

        let host_user_ctrl = host_identity.current_control().unwrap();
        let space_refreshed = enrolled
            && host_sess
                .kernel()
                .unwrap()
                .authority(DOMAIN)
                .unwrap()
                .current_phase_includes_user_control(scenario.user, host_user_ctrl);
        let enrollee_unlocked = enrollee_state.phase == EnrolleePairingPhase::Enrolled;

        [
            scenario.id,
            handshake,
            approval,
            i64::from(approver_active),
            host_head,
            sync_head,
            outbox,
            i64::from(enrolled),
            i64::from(space_refreshed),
            i64::from(enrollee_unlocked),
            i64::from(self.space_access),
            self.last_result,
        ]
    }
}

#[test]
#[ignore = "requires TLC workflow graph; run node verification/pairing-outbox/check.mjs through mise"]
fn replays_tlc_pairing_outbox_graph() {
    let path =
        std::env::var_os("NOOSALT_PAIRING_OUTBOX_TRACES").expect("missing pairing-outbox graph");
    let counts = trace_replay::replay::<_, 12>(path, Fixtures::new, |fixtures, trace| {
        let scenario = &fixtures.scenarios[usize::try_from(trace[0].event[1]).unwrap()];
        let mut replay = Replay::new(scenario);
        for (index, step) in trace.iter().enumerate() {
            if index > 0 {
                replay.apply(scenario, step.event);
            }
            assert_eq!(
                replay.observation(scenario),
                step.observation,
                "pairing-outbox mismatch at line {} (scenario {}, event {:?})",
                step.line,
                scenario.id,
                step.event,
            );
        }
    });
    assert!(counts.traces > 1 && counts.transitions > 0);
    println!(
        "Replayed {} TLC traces and {} pairing-outbox transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
