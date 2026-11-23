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
    use identity_root::RecoveryPhrase;
    use protocol_crypto::{
        DeviceSigner, DeviceSigningKey, DomainIndexKey, EntropySource, EntropyUnavailable,
        HpkeReceivingKey, ManagementSigningKey,
    };
    use protocol_types::control::ControlScope;
    use protocol_types::seal::{HistorySeal, HistorySealIndex};
    use protocol_types::*;
    use replica_kernel::authority::{
        DomainChange, DomainGenesis, DomainProposal, DomainRecovery, Role,
    };
    use replica_kernel::identity::{DeviceRegistration, Identity, UserGenesis};
    use replica_kernel::{
        Appointment, ControlRecord, ControlStatus, DeviceRef, GrantAction, GrantAudience, Kernel,
        Request, RuleError, SignedGrantV1, SignedRequest, Subject,
    };

    use super::trace_replay;

    const DOMAIN: AccessDomainId = AccessDomainId::from_bytes([0xa1; 32]);
    const PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xc1; 32]);
    const IDENTITY_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xd1; 32]);
    const GRANT_TARGETED_ID: InvitationId = InvitationId::from_bytes([0x11; 32]);
    const GRANT_OPEN_ID: InvitationId = InvitationId::from_bytes([0x22; 32]);

    struct Entropy(u8);

    impl EntropySource for Entropy {
        fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
            output.fill(self.0);
            self.0 = self.0.wrapping_add(1);
            Ok(())
        }
    }

    struct Actor {
        user: UserId,
        root: RecoveryPhrase,
        device: DeviceSigningKey,
        genesis: UserGenesis,
    }

    impl Actor {
        fn new(seed: u8) -> Self {
            let mut entropy = Entropy(seed);
            let root = RecoveryPhrase::generate(&mut entropy).unwrap();
            let user = root.user_id();
            let device = DeviceSigningKey::generate(&mut entropy).unwrap();
            let manager =
                ManagementSigningKey::generate(ControlScope::User(user), &mut entropy).unwrap();
            let receiving = HpkeReceivingKey::generate(&mut entropy).unwrap();
            let registration = DeviceRegistration::sign(
                user,
                EndpointId::from_bytes([seed; 32]),
                receiving.public_key(),
                &device,
            )
            .unwrap();
            let appointment = Appointment::new(0, registration.subject, &manager).unwrap();
            let genesis = UserGenesis::sign(
                IDENTITY_PROFILE,
                registration,
                appointment,
                root.recovery_public_key(),
                &root,
            )
            .unwrap();
            Self {
                user,
                root,
                device,
                genesis,
            }
        }

        fn subject(&self) -> Subject {
            Subject {
                user: self.user,
                device: self.device.device_id(),
            }
        }

        fn reference(&self, kernel: &Kernel) -> DeviceRef {
            kernel
                .identity(self.user)
                .unwrap()
                .current_device(self.device.device_id())
                .unwrap()
                .reference()
        }

        fn identity(&self) -> Identity {
            Identity::initialize(&self.genesis, self.user, IDENTITY_PROFILE).unwrap()
        }
    }

    struct Fixtures {
        owner: Actor,
        manager_actor: Actor,
        candidate_a: Actor,
        candidate_b: Actor,
        initial_manager_key: ManagementSigningKey,
        recovery_manager_key: ManagementSigningKey,
        genesis: DomainGenesis,
        promote_manager_record: ControlRecord<DomainProposal>,
        grant_targeted: SignedGrantV1,
        grant_open: SignedGrantV1,
        owner_ref: DeviceRef,
    }

    impl Fixtures {
        fn new() -> Self {
            let owner = Actor::new(10);
            let manager_actor = Actor::new(20);
            let candidate_a = Actor::new(30);
            let candidate_b = Actor::new(40);

            let initial_manager_key =
                ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe0))
                    .unwrap();
            let recovery_manager_key =
                ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe8))
                    .unwrap();

            let mut kernel = Kernel::new(&mut Entropy(0xf0)).unwrap();
            for actor in [&owner, &manager_actor, &candidate_a, &candidate_b] {
                kernel.add_identity(actor.identity()).unwrap();
            }

            let owner_ref = owner.reference(&kernel);
            let manager_ref = manager_actor.reference(&kernel);

            let appointment = Appointment::new(0, owner.subject(), &initial_manager_key).unwrap();
            let genesis = DomainGenesis::sign(
                DOMAIN,
                owner_ref,
                appointment,
                owner_ref,
                DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]).commitment(),
                IntentNonce::from_bytes([0; 32]),
                &owner.device,
            )
            .unwrap();
            let owner_caller = kernel.authenticate(owner.subject(), &owner.device).unwrap();
            kernel.create_domain(&owner_caller, &genesis).unwrap();
            let genesis_id = genesis.id();

            let promote_request = Request {
                scope: ControlScope::Domain(DOMAIN),
                predecessor: genesis_id,
                term: 0,
                requester: owner_ref,
                nonce: IntentNonce::from_bytes([0xfe; 32]),
                action: DomainProposal {
                    change: DomainChange::SetMember {
                        user: manager_actor.user,
                        role: Some(Role::Manager {
                            editors: true,
                            viewers: true,
                        }),
                    },
                    seal: HistorySeal::empty(DOMAIN),
                },
            };
            let promote_manager_record = ControlRecord::sign(
                SignedRequest::sign(promote_request, &owner.device).unwrap(),
                owner_ref,
                &initial_manager_key,
            )
            .unwrap();

            let ticket_key_t = DeviceSigningKey::generate(&mut Entropy(0x71)).unwrap();
            let ticket_key_o = DeviceSigningKey::generate(&mut Entropy(0x79)).unwrap();

            let grant_targeted = SignedGrantV1::sign(
                GRANT_TARGETED_ID,
                PROFILE,
                manager_ref,
                *ticket_key_t.device_id().as_bytes(),
                None,
                GrantAction::AdmitMember {
                    domain: DOMAIN,
                    domain_genesis: genesis_id,
                    space: None,
                    role: Role::Editor,
                    include_history: false,
                    audience: GrantAudience::Targeted(candidate_a.user),
                },
                &manager_actor.device,
            )
            .unwrap();

            let grant_open = SignedGrantV1::sign(
                GRANT_OPEN_ID,
                PROFILE,
                manager_ref,
                *ticket_key_o.device_id().as_bytes(),
                None,
                GrantAction::AdmitMember {
                    domain: DOMAIN,
                    domain_genesis: genesis_id,
                    space: None,
                    role: Role::Editor,
                    include_history: false,
                    audience: GrantAudience::Open { max_uses: Some(2) },
                },
                &manager_actor.device,
            )
            .unwrap();

            Self {
                owner,
                manager_actor,
                candidate_a,
                candidate_b,
                initial_manager_key,
                recovery_manager_key,
                genesis,
                promote_manager_record,
                grant_targeted,
                grant_open,
                owner_ref,
            }
        }

        fn reset(&self, scenario: i64) -> Replay {
            let mut kernel = Kernel::new(&mut Entropy(0xf0)).unwrap();
            for actor in [
                &self.owner,
                &self.manager_actor,
                &self.candidate_a,
                &self.candidate_b,
            ] {
                kernel.add_identity(actor.identity()).unwrap();
            }
            let owner_caller = kernel
                .authenticate(self.owner.subject(), &self.owner.device)
                .unwrap();
            kernel.create_domain(&owner_caller, &self.genesis).unwrap();
            let base = kernel
                .observe_domain(DOMAIN, &self.promote_manager_record)
                .unwrap();
            kernel
                .finish_domain(DOMAIN, base, &HistorySealIndex::empty(DOMAIN))
                .unwrap();

            Replay {
                scenario,
                kernel,
                base,
                head: base,
                term: 0,
                recovered: false,
                nonce_seq: 1,
                last_result: -1,
            }
        }
    }

    struct Replay {
        scenario: i64,
        kernel: Kernel,
        base: DomainControlId,
        head: DomainControlId,
        term: u64,
        recovered: bool,
        nonce_seq: u64,
        last_result: i64,
    }

    impl Replay {
        fn next_nonce(&mut self) -> IntentNonce {
            let mut bytes = [0_u8; 32];
            bytes[..8].copy_from_slice(&self.nonce_seq.to_be_bytes());
            self.nonce_seq += 1;
            IntentNonce::from_bytes(bytes)
        }

        fn should_settle(&self) -> bool {
            self.scenario == 0 || self.recovered
        }

        fn submit_change(&mut self, fixtures: &Fixtures, change: DomainChange) {
            let manager_key = if self.recovered {
                &fixtures.recovery_manager_key
            } else {
                &fixtures.initial_manager_key
            };
            let request = Request {
                scope: ControlScope::Domain(DOMAIN),
                predecessor: self.head,
                term: self.term,
                requester: fixtures.owner_ref,
                nonce: self.next_nonce(),
                action: DomainProposal {
                    change,
                    seal: HistorySeal::empty(DOMAIN),
                },
            };
            let record = ControlRecord::sign(
                SignedRequest::sign(request, &fixtures.owner.device).unwrap(),
                fixtures.owner_ref,
                manager_key,
            )
            .unwrap();
            match self.kernel.observe_domain(DOMAIN, &record) {
                Ok(id) => {
                    self.head = id;
                    if self.should_settle() {
                        self.kernel
                            .finish_domain(DOMAIN, id, &HistorySealIndex::empty(DOMAIN))
                            .unwrap();
                    }
                    self.last_result = 1;
                }
                Err(RuleError::WrongSubject) => self.last_result = 2,
                Err(RuleError::NotAuthorized) => self.last_result = 3,
                Err(RuleError::InvalidChange) => self.last_result = 4,
                Err(other) => panic!("unexpected observe_domain error: {other:?}"),
            }
        }

        fn apply(&mut self, fixtures: &Fixtures, event: [i64; 4]) {
            match event[0] {
                1 => {
                    let user = if event[1] == 0 {
                        fixtures.candidate_a.user
                    } else {
                        fixtures.candidate_b.user
                    };
                    self.submit_change(
                        fixtures,
                        DomainChange::AdmitMemberWithGrant {
                            grant: Box::new(fixtures.grant_targeted.clone()),
                            user,
                            phase_grant: None,
                        },
                    );
                }
                2 => {
                    let user = if event[1] == 0 {
                        fixtures.candidate_a.user
                    } else {
                        fixtures.candidate_b.user
                    };
                    self.submit_change(
                        fixtures,
                        DomainChange::AdmitMemberWithGrant {
                            grant: Box::new(fixtures.grant_open.clone()),
                            user,
                            phase_grant: None,
                        },
                    );
                }
                3 => {
                    let grant_id = if event[1] == 0 {
                        GRANT_TARGETED_ID
                    } else {
                        GRANT_OPEN_ID
                    };
                    self.submit_change(fixtures, DomainChange::RevokeGrant { grant_id });
                }
                4 => {
                    let role = match event[1] {
                        0 => None,
                        1 => Some(Role::Editor),
                        other => panic!("unexpected issuer demotion effect: {other}"),
                    };
                    self.submit_change(
                        fixtures,
                        DomainChange::SetMember {
                            user: fixtures.manager_actor.user,
                            role,
                        },
                    );
                }
                5 => {
                    let selected = if self.scenario == 0 {
                        self.head
                    } else {
                        self.base
                    };
                    let recovery = DomainRecovery::sign(
                        DomainRecovery {
                            domain: DOMAIN,
                            owner: fixtures.owner.user,
                            parents: CanonicalSet::new(vec![self.head]),
                            selected,
                            manager: Appointment::new(
                                10,
                                fixtures.owner.subject(),
                                &fixtures.recovery_manager_key,
                            )
                            .unwrap(),
                            host: fixtures.owner_ref,
                            nonce: self.next_nonce(),
                            signature: Ed25519Signature::from_bytes([0; 64]),
                        },
                        &fixtures.owner.root,
                    )
                    .unwrap();
                    let id = self.kernel.recover_domain(&recovery).unwrap();
                    self.head = id;
                    self.term = 10;
                    self.recovered = true;
                    self.last_result = 1;
                }
                other => panic!("unknown signed-grants action: {other}"),
            }
        }

        fn observation(&self, fixtures: &Fixtures) -> [i64; 10] {
            let authority = self.kernel.authority(DOMAIN).unwrap();
            let status = match authority.status() {
                ControlStatus::Ready => 0,
                ControlStatus::WaitingSeal => 1,
                ControlStatus::Fork => 2,
            };
            let issuer_role = match authority.member_role(fixtures.manager_actor.user).unwrap() {
                Some(Role::Manager { .. }) => 2,
                Some(Role::Editor) => 1,
                None => 0,
                other => panic!("unexpected issuer role: {other:?}"),
            };
            let admitted_a = match authority.member_role(fixtures.candidate_a.user).unwrap() {
                Some(Role::Editor) => 1,
                None => 0,
                other => panic!("unexpected candidate A role: {other:?}"),
            };
            let admitted_b = match authority.member_role(fixtures.candidate_b.user).unwrap() {
                Some(Role::Editor) => 1,
                None => 0,
                other => panic!("unexpected candidate B role: {other:?}"),
            };
            let uses_t = match authority.grant_use_count(GRANT_TARGETED_ID) {
                Ok(n) => i64::from(n),
                Err(RuleError::WaitingSeal) => -1,
                other => panic!("unexpected targeted grant use count result: {other:?}"),
            };
            let uses_o = match authority.grant_use_count(GRANT_OPEN_ID) {
                Ok(n) => i64::from(n),
                Err(RuleError::WaitingSeal) => -1,
                other => panic!("unexpected open grant use count result: {other:?}"),
            };
            let revoked_t = match authority.is_grant_revoked(GRANT_TARGETED_ID) {
                Ok(b) => i64::from(b),
                Err(RuleError::WaitingSeal) => -1,
                other => panic!("unexpected targeted grant revoked result: {other:?}"),
            };
            let revoked_o = match authority.is_grant_revoked(GRANT_OPEN_ID) {
                Ok(b) => i64::from(b),
                Err(RuleError::WaitingSeal) => -1,
                other => panic!("unexpected open grant revoked result: {other:?}"),
            };
            [
                self.scenario,
                status,
                issuer_role,
                admitted_a,
                admitted_b,
                uses_t,
                uses_o,
                revoked_t,
                revoked_o,
                self.last_result,
            ]
        }
    }

    #[test]
    #[ignore = "requires TLC signed-grants graph; run node verification/signed-grants/check.mjs"]
    fn replays_tlc_signed_grants_graph() {
        let path = std::env::var_os("NOOSALT_SIGNED_GRANTS_TRACES")
            .expect("missing signed-grants trace artifact");
        let counts = trace_replay::replay::<_, 10>(path, Fixtures::new, |fixtures, trace| {
            let scenario = trace[0].event[1];
            let mut replay = fixtures.reset(scenario);
            for (index, step) in trace.iter().enumerate() {
                if index > 0 {
                    replay.apply(fixtures, step.event);
                }
                assert_eq!(
                    replay.observation(fixtures),
                    step.observation,
                    "TLC conformance mismatch at trace line {} (scenario {}, event {:?})",
                    step.line,
                    scenario,
                    step.event,
                );
            }
        });
        assert!(counts.traces > 2 && counts.transitions > 0);
        println!(
            "Replayed {} TLC traces and {} signed-grants transitions on {} workers",
            counts.traces, counts.transitions, counts.workers
        );
    }
}
