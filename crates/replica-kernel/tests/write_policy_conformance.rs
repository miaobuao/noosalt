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
        HpkeReceivingKey, ManagementSigningKey, ObjectBinding, ObjectKey, PhaseSecret,
    };
    use protocol_types::control::ControlScope;
    use protocol_types::seal::HistorySealIndex;
    use protocol_types::*;
    use replica_kernel::authority::{DomainChange, DomainGenesis, DomainProposal, Role};
    use replica_kernel::files::{
        DirectoryChange, FileContentRef, FileVersion, FileVersionProposal, OpenedResourceFact,
        ResourceFact, ResourceMetadata,
    };
    use replica_kernel::identity::{DeviceRegistration, Identity, UserGenesis};
    use replica_kernel::keys::PhaseSecretBinding;
    use replica_kernel::objects::ManifestDescriptor;
    use replica_kernel::{
        Appointment, ControlRecord, DeviceRef, Kernel, Request, RuleError, SignedRequest, Subject,
    };

    use super::trace_replay;

    const DOMAIN: AccessDomainId = AccessDomainId::from_bytes([0xa2; 32]);
    const PROFILE: ProtocolProfileId = ProtocolProfileId::from_bytes([0xc2; 32]);
    const IDENTITY_PROFILE: IdentityProfileId = IdentityProfileId::from_bytes([0xd2; 32]);
    const FILE_MGR: ResourceId = ResourceId::from_bytes([0xe1; 32]);
    const FILE_AUTH: ResourceId = ResourceId::from_bytes([0xe2; 32]);
    const DIR_STICKY: ResourceId = ResourceId::from_bytes([0xe3; 32]);
    const FILE_DOM: ResourceId = ResourceId::from_bytes([0xe4; 32]);
    const ENTRY_B: EntryId = EntryId::from_bytes([0xf1; 32]);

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
        device: DeviceSigningKey,
        receiving: HpkeReceivingKey,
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
                device,
                receiving,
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

    fn content(root_seed: u8) -> FileContentRef {
        FileContentRef::new(
            ManifestDescriptor::new(
                ObjectBinding {
                    object_id: ObjectId::from_bytes([root_seed; 32]),
                    domain_id: DOMAIN,
                    kind: protocol_types::cipher::CipherKind::ManifestBranch,
                    plaintext_length: 3,
                },
                ObjectKey::from_bytes([0x55; 32]),
                0,
                0,
            )
            .unwrap(),
        )
        .unwrap()
    }

    struct Fixtures {
        owner: Actor,
        member_a: Actor,
        member_b: Actor,
        manager_key: ManagementSigningKey,
    }

    impl Fixtures {
        fn new() -> Self {
            Self {
                owner: Actor::new(10),
                member_a: Actor::new(20),
                member_b: Actor::new(30),
                manager_key: ManagementSigningKey::generate(
                    ControlScope::Domain(DOMAIN),
                    &mut Entropy(0xe0),
                )
                .unwrap(),
            }
        }

        fn reset(&self) -> Replay {
            let mut kernel = Kernel::new(&mut Entropy(0xf0)).unwrap();
            for actor in [&self.owner, &self.member_a, &self.member_b] {
                kernel.add_identity(actor.identity()).unwrap();
            }
            let owner_ref = self.owner.reference(&kernel);
            let appointment = Appointment::new(0, self.owner.subject(), &self.manager_key).unwrap();
            let genesis = DomainGenesis::sign(
                DOMAIN,
                owner_ref,
                appointment,
                owner_ref,
                DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]).commitment(),
                IntentNonce::from_bytes([0; 32]),
                &self.owner.device,
            )
            .unwrap();
            let owner_caller = kernel
                .authenticate(self.owner.subject(), &self.owner.device)
                .unwrap();
            kernel.create_domain(&owner_caller, &genesis).unwrap();

            let mut replay = Replay {
                kernel,
                nonce_seq: 1,
                seed: 1,
                phase: 0,
                mgr_tip: FactId::from_object_id(ObjectId::from_bytes([0; 32])),
                mgr_ver: 0,
                auth_tip: FactId::from_object_id(ObjectId::from_bytes([0; 32])),
                auth_ver: 0,
                sticky_tip: FactId::from_object_id(ObjectId::from_bytes([0; 32])),
                sticky_entry_id: None,
                entry_b_state: 0,
                dom_tip: FactId::from_object_id(ObjectId::from_bytes([0; 32])),
                dom_ver: 0,
                phase0_control: genesis.id(),
                phase0_secret: None,
                phase0_source: None,
                last_result: -1,
            };

            replay.rotate_ready(self, HistorySealIndex::empty(DOMAIN));
            replay.set_member(
                self,
                self.member_a.user,
                Some(Role::Manager {
                    editors: true,
                    viewers: true,
                }),
                HistorySealIndex::empty(DOMAIN),
            );
            replay.rotate_ready(self, HistorySealIndex::empty(DOMAIN));
            replay.set_member(
                self,
                self.member_b.user,
                Some(Role::Editor),
                HistorySealIndex::empty(DOMAIN),
            );
            replay.rotate_ready(self, HistorySealIndex::empty(DOMAIN));

            // Capture phase-0 control + MemberA's phase-0 key material for stale replay testing.
            let ctrl0 = replay
                .kernel
                .authority(DOMAIN)
                .unwrap()
                .current_control()
                .unwrap();
            let caller_a = replay
                .kernel
                .authenticate(self.member_a.subject(), &self.member_a.device)
                .unwrap();
            let secret0 = replay
                .kernel
                .open_current_phase_secret(&caller_a, DOMAIN, &self.member_a.receiving)
                .unwrap();
            let source0 = replay
                .kernel
                .historical_phase_secret_source(DOMAIN, ctrl0)
                .unwrap()
                .clone();
            replay.phase0_control = ctrl0;
            replay.phase0_secret = Some(secret0);
            replay.phase0_source = Some(source0);

            // Initialize four resources in phase 0.
            replay.mgr_tip = replay
                .commit_file(
                    &self.owner,
                    FILE_MGR,
                    vec![],
                    Some(ResourceWritePolicy::ManagersOnly),
                )
                .unwrap();
            replay.auth_tip = replay
                .commit_file(
                    &self.member_a,
                    FILE_AUTH,
                    vec![],
                    Some(ResourceWritePolicy::AuthorOnly),
                )
                .unwrap();
            replay.sticky_tip = replay
                .commit_dir(
                    &self.owner,
                    DIR_STICKY,
                    vec![],
                    DirectoryChange::Initialize {
                        write_policy: ResourceWritePolicy::AuthorOnly,
                    },
                )
                .unwrap();
            replay.dom_tip = replay
                .commit_file(
                    &self.owner,
                    FILE_DOM,
                    vec![],
                    Some(ResourceWritePolicy::DomainEditors),
                )
                .unwrap();

            replay
        }
    }

    struct Replay {
        kernel: Kernel,
        nonce_seq: u64,
        seed: u8,
        phase: i64,
        mgr_tip: FactId,
        mgr_ver: i64,
        auth_tip: FactId,
        auth_ver: i64,
        sticky_tip: FactId,
        sticky_entry_id: Option<FactId>,
        entry_b_state: i64,
        dom_tip: FactId,
        dom_ver: i64,
        phase0_control: DomainControlId,
        phase0_secret: Option<PhaseSecret>,
        phase0_source: Option<PhaseSecretBinding>,
        last_result: i64,
    }

    impl Replay {
        fn next_nonce(&mut self) -> IntentNonce {
            let mut bytes = [0_u8; 32];
            bytes[..8].copy_from_slice(&self.nonce_seq.to_be_bytes());
            self.nonce_seq += 1;
            IntentNonce::from_bytes(bytes)
        }

        fn next_seed(&mut self) -> u8 {
            let seed = self.seed;
            self.seed = self.seed.wrapping_add(1).max(1);
            seed
        }

        fn current_seal(&self, fixtures: &Fixtures) -> HistorySealIndex {
            let caller = self
                .kernel
                .authenticate(fixtures.owner.subject(), &fixtures.owner.device)
                .unwrap();
            self.kernel.current_seal_index(&caller, DOMAIN).unwrap()
        }

        fn set_member(
            &mut self,
            fixtures: &Fixtures,
            user: UserId,
            role: Option<Role>,
            seal: HistorySealIndex,
        ) {
            let authority = self.kernel.authority(DOMAIN).unwrap();
            let owner_ref = fixtures.owner.reference(&self.kernel);
            let req = Request {
                scope: ControlScope::Domain(DOMAIN),
                predecessor: authority.current_control().unwrap(),
                term: authority.manager().unwrap().term,
                requester: owner_ref,
                nonce: self.next_nonce(),
                action: DomainProposal {
                    change: DomainChange::SetMember { user, role },
                    seal: seal.commitment(),
                },
            };
            let rec = ControlRecord::sign(
                SignedRequest::sign(req, &fixtures.owner.device).unwrap(),
                owner_ref,
                &fixtures.manager_key,
            )
            .unwrap();
            let id = self.kernel.observe_domain(DOMAIN, &rec).unwrap();
            self.kernel.finish_domain(DOMAIN, id, &seal).unwrap();
        }

        fn rotate_ready(&mut self, fixtures: &Fixtures, seal: HistorySealIndex) {
            let caller = self
                .kernel
                .authenticate(fixtures.owner.subject(), &fixtures.owner.device)
                .unwrap();
            let nonce = self.next_nonce();
            let seed = self.next_seed();
            let prepared = self
                .kernel
                .prepare_key_distribution(
                    &caller,
                    DOMAIN,
                    PROFILE,
                    nonce,
                    &DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
                    &mut Entropy(seed),
                )
                .unwrap();
            let authority = self.kernel.authority(DOMAIN).unwrap();
            let owner_ref = fixtures.owner.reference(&self.kernel);
            let req = Request {
                scope: ControlScope::Domain(DOMAIN),
                predecessor: authority.current_control().unwrap(),
                term: authority.manager().unwrap().term,
                requester: owner_ref,
                nonce: self.next_nonce(),
                action: DomainProposal {
                    change: DomainChange::RotateSecret {
                        distribution: Box::new(prepared.distribution().clone()),
                    },
                    seal: seal.commitment(),
                },
            };
            let rec = ControlRecord::sign(
                SignedRequest::sign(req, &fixtures.owner.device).unwrap(),
                owner_ref,
                &fixtures.manager_key,
            )
            .unwrap();
            let id = self.kernel.observe_domain(DOMAIN, &rec).unwrap();
            self.kernel.finish_domain(DOMAIN, id, &seal).unwrap();
        }

        fn commit_file(
            &mut self,
            actor: &Actor,
            resource: ResourceId,
            parents: Vec<FactId>,
            write_policy: Option<ResourceWritePolicy>,
        ) -> Result<FactId, RuleError> {
            let caller = self
                .kernel
                .authenticate(actor.subject(), &actor.device)
                .unwrap();
            let seed = self.next_seed();
            let proposal = FileVersionProposal {
                target: ResourceRef {
                    domain: DOMAIN,
                    resource,
                },
                profile: PROFILE,
                parents: CanonicalSet::new(parents),
                version: FileVersion {
                    content: content(seed),
                    adopted_from: None,
                    write_policy,
                },
            };
            let plan = self.kernel.plan_file_version(&caller, &proposal)?;
            let secret = self
                .kernel
                .open_current_phase_secret(&caller, DOMAIN, &actor.receiving)
                .unwrap();
            let mut entropy = Entropy(seed);
            let prepared = self.kernel.prepare_file_plan_admission(
                &caller,
                &plan,
                &secret,
                &actor.device,
                &mut entropy,
            )?;
            self.kernel.commit_admission(prepared)
        }

        fn commit_dir(
            &mut self,
            actor: &Actor,
            resource: ResourceId,
            parents: Vec<FactId>,
            change: DirectoryChange,
        ) -> Result<FactId, RuleError> {
            let caller = self
                .kernel
                .authenticate(actor.subject(), &actor.device)
                .unwrap();
            let seed = self.next_seed();
            let secret = self
                .kernel
                .open_current_phase_secret(&caller, DOMAIN, &actor.receiving)
                .unwrap();
            let mut entropy = Entropy(seed);
            let prepared = self.kernel.prepare_directory_admission(
                &caller,
                ResourceRef {
                    domain: DOMAIN,
                    resource,
                },
                PROFILE,
                CanonicalSet::new(parents),
                change,
                &secret,
                &actor.device,
                &mut entropy,
            )?;
            self.kernel.commit_admission(prepared)
        }

        fn actor(fixtures: &Fixtures, idx: i64) -> &Actor {
            match idx {
                0 => &fixtures.owner,
                1 => &fixtures.member_a,
                2 => &fixtures.member_b,
                other => panic!("unexpected actor index: {other}"),
            }
        }

        fn record_outcome<T>(&mut self, res: Result<T, RuleError>) -> Option<T> {
            match res {
                Ok(val) => {
                    self.last_result = 1;
                    Some(val)
                }
                Err(RuleError::NotAuthorized) => {
                    self.last_result = 2;
                    None
                }
                Err(RuleError::ClosedPhase) => {
                    self.last_result = 3;
                    None
                }
                Err(other) => panic!("unexpected kernel rule error: {other:?}"),
            }
        }

        fn apply(&mut self, fixtures: &Fixtures, event: [i64; 4]) {
            match event[0] {
                1 => {
                    let seal = self.current_seal(fixtures);
                    self.set_member(fixtures, fixtures.member_a.user, Some(Role::Editor), seal);
                    self.rotate_ready(fixtures, HistorySealIndex::empty(DOMAIN));
                    self.phase = 1;
                    self.last_result = 1;
                }
                2 => {
                    let actor = Self::actor(fixtures, event[1]);
                    let res = self.commit_file(actor, FILE_MGR, vec![self.mgr_tip], None);
                    if let Some(id) = self.record_outcome(res) {
                        self.mgr_tip = id;
                        self.mgr_ver += 1;
                    }
                }
                3 => {
                    let actor = Self::actor(fixtures, event[1]);
                    let res = self.commit_file(actor, FILE_AUTH, vec![self.auth_tip], None);
                    if let Some(id) = self.record_outcome(res) {
                        self.auth_tip = id;
                        self.auth_ver += 1;
                    }
                }
                4 => {
                    let res = self.commit_dir(
                        &fixtures.member_b,
                        DIR_STICKY,
                        vec![self.sticky_tip],
                        DirectoryChange::Create {
                            entry: ENTRY_B,
                            name: EntryName::new("note-b").unwrap(),
                            target: ResourceRef {
                                domain: DOMAIN,
                                resource: FILE_DOM,
                            },
                        },
                    );
                    if let Some(id) = self.record_outcome(res) {
                        self.sticky_tip = id;
                        self.sticky_entry_id = Some(id);
                        self.entry_b_state = 1;
                    }
                }
                5 => {
                    let actor = Self::actor(fixtures, event[1]);
                    let created_id = self.sticky_entry_id.expect("missing sticky entry creation");
                    let res = self.commit_dir(
                        actor,
                        DIR_STICKY,
                        vec![self.sticky_tip],
                        DirectoryChange::Remove {
                            entry: ENTRY_B,
                            observed: CanonicalSet::new(vec![created_id]),
                        },
                    );
                    if let Some(id) = self.record_outcome(res) {
                        self.sticky_tip = id;
                        self.entry_b_state = 2;
                    }
                }
                6 => {
                    let actor = Self::actor(fixtures, event[1]);
                    let res = self.commit_file(actor, FILE_DOM, vec![self.dom_tip], None);
                    if let Some(id) = self.record_outcome(res) {
                        self.dom_tip = id;
                        self.dom_ver += 1;
                    }
                }
                7 => {
                    let actor = &fixtures.member_a;
                    let seed = self.next_seed();
                    let stale_body = ResourceFact {
                        domain: DOMAIN,
                        resource: FILE_MGR,
                        profile: PROFILE,
                        author: actor.reference(&self.kernel),
                        policy: self.phase0_control,
                        parents: CanonicalSet::new(vec![self.mgr_tip]),
                        metadata: ResourceMetadata::File(FileVersion::next(content(seed), None)),
                        write_grant: None,
                    };
                    let mut entropy = Entropy(seed);
                    let stale_fact = OpenedResourceFact::seal(
                        stale_body,
                        self.phase0_source.as_ref().unwrap(),
                        self.phase0_secret.as_ref().unwrap(),
                        &actor.device,
                        &mut entropy,
                    )
                    .unwrap();
                    let caller = self
                        .kernel
                        .authenticate(actor.subject(), &actor.device)
                        .unwrap();
                    let res = self.kernel.prepare_admission(&caller, &stale_fact);
                    if let Some(prepared) = self.record_outcome(res) {
                        self.kernel.commit_admission(prepared).unwrap();
                    }
                }
                other => panic!("unknown write-policy action: {other}"),
            }
        }

        fn observation(&self, fixtures: &Fixtures) -> [i64; 7] {
            let authority = self.kernel.authority(DOMAIN).unwrap();
            let role_a = match authority.current_role(fixtures.member_a.user).unwrap() {
                Role::Manager { .. } => 2,
                Role::Editor => 1,
                other => panic!("unexpected member_a role: {other:?}"),
            };
            [
                self.phase,
                role_a,
                self.mgr_ver,
                self.auth_ver,
                self.entry_b_state,
                self.dom_ver,
                self.last_result,
            ]
        }
    }

    #[test]
    #[ignore = "requires TLC write-policy graph; run node verification/write-policy/check.mjs"]
    fn replays_tlc_write_policy_graph() {
        let path = std::env::var_os("NOOSALT_WRITE_POLICY_TRACES")
            .expect("missing write-policy trace artifact");
        let counts = trace_replay::replay::<_, 7>(path, Fixtures::new, |fixtures, trace| {
            let mut replay = fixtures.reset();
            for (index, step) in trace.iter().enumerate() {
                if index > 0 {
                    replay.apply(fixtures, step.event);
                }
                assert_eq!(
                    replay.observation(fixtures),
                    step.observation,
                    "TLC conformance mismatch at trace line {} (event {:?})",
                    step.line,
                    step.event,
                );
            }
        });
        assert!(counts.traces > 2 && counts.transitions > 0);
        println!(
            "Replayed {} TLC traces and {} write-policy transitions on {} workers",
            counts.traces, counts.transitions, counts.workers
        );
    }
}
