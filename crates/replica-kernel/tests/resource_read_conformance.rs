// Finite public-API conformance for independent resource, member and source
// evidence. This is neither a cryptographic proof nor full Rust refinement.
#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]
#![cfg(not(target_arch = "wasm32"))]

use std::num::NonZeroUsize;

use protocol_crypto::{
    DeviceSigner, DeviceSigningKey, DomainIndexKey, ManagementSigningKey, PhaseSecret,
};
use protocol_types::control::ControlScope;
use protocol_types::inventory::{InventoryIndex, InventoryPrefix};
use protocol_types::seal::{HistorySealIndex, ResourceSealProof};
use protocol_types::*;
use replica_kernel::authority::{
    DomainChange, DomainGenesis, DomainProposal, DomainRecovery, Role,
};
use replica_kernel::files::OpenedResourceFact;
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

const OTHER: ResourceId = ResourceId::from_bytes([0xb1; 32]);
const SCENARIOS: usize = 16;
type Event = [i64; 4];
type Observation = [i64; 11];
type SealedControl = (ControlRecord<DomainProposal>, HistorySealIndex);

#[derive(Clone, Copy, Eq, PartialEq)]
enum AuthorCase {
    Original,
    Unconfirmed,
    Proven,
}

struct Case {
    genesis: DomainGenesis,
    basis: [SealedControl; 3],
    facts: [OpenedResourceFact; 5],
    records: [ControlRecord<DomainProposal>; 2],
    indexes: [HistorySealIndex; 2],
    original_secret: PhaseSecret,
    current_secret: PhaseSecret,
    extension: ControlRecord<DomainProposal>,
    fork: ControlRecord<DomainProposal>,
    recovery: Option<DomainRecovery>,
    freeze: ControlRecord<DeviceChanges>,
    enrollment: ControlRecord<DeviceChanges>,
    rejoin: [ControlRecord<DomainProposal>; 2],
    author_enrollment: Option<ControlRecord<DeviceChanges>>,
    author_retirement: Option<ControlRecord<DeviceChanges>>,
}

impl Case {
    fn new(actors: &[Actor; 3], author_case: AuthorCase) -> Self {
        let [owner, member, newcomer] = actors;
        let manager = fresh_manager(0xe0);
        let mut remote = Kernel::new(&mut Entropy(0xf0)).unwrap();
        for actor in actors {
            remote.add_identity(actor.identity()).unwrap();
        }
        let extra = DeviceSigningKey::generate(&mut Entropy(0x88)).unwrap();
        let author_enrollment = (author_case != AuthorCase::Original).then(|| {
            let enrollment = user_record(
                member,
                member.genesis.id(),
                DeviceChanges {
                    enroll: vec![registration(member.user, &extra, 0x89)],
                    retire: CanonicalSet::new(vec![]),
                    next_manager: None,
                },
                0x8a,
            );
            remote.observe_user(&enrollment).unwrap();
            enrollment
        });
        let author_retirement = author_enrollment.as_ref().map(|enrollment| {
            user_record(
                member,
                UserControlId::from_object_id(enrollment.object_id()),
                DeviceChanges {
                    enroll: vec![],
                    retire: CanonicalSet::new(vec![extra.device_id()]),
                    next_manager: None,
                },
                0x8b,
            )
        });
        let genesis = DomainGenesis::sign(
            DOMAIN,
            owner.reference(&remote),
            Appointment::new(0, owner.subject(), &manager).unwrap(),
            owner.reference(&remote),
            DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]).commitment(),
            IntentNonce::from_bytes([0; 32]),
            &owner.device,
        )
        .unwrap();
        remote
            .create_domain(&owner.caller(&remote), &genesis)
            .unwrap();
        let initial = rotation(&mut remote, owner, &manager);
        let original_secret = phase_secret(&remote, owner);
        let old_policy = control(&initial.0);
        let root = file(&remote, owner, vec![], 1);
        remote.retain_history_candidate(&root).unwrap();
        let member_index = seal_facts(&[&root]);
        let add_member = domain_record_with_seal(
            &remote,
            owner,
            owner,
            &manager,
            DomainChange::SetMember {
                user: member.user,
                role: Some(if author_case == AuthorCase::Original {
                    Role::Viewer
                } else {
                    Role::Editor
                }),
            },
            &member_index,
            0x41,
        );
        apply_sealed_domain(&mut remote, &add_member, &member_index);
        let current = rotation(&mut remote, owner, &manager);
        let current_secret = phase_secret(&remote, owner);
        assert_eq!(remote.authority(DOMAIN).unwrap().current_phase(), Ok(3));
        let next = file(&remote, owner, vec![root.id()], 2);
        let mut unsealed = file(&remote, owner, vec![root.id()], 3);
        if author_case != AuthorCase::Original {
            let mut body = unsealed.body().clone();
            body.author = remote
                .identity(member.user)
                .unwrap()
                .current_device(extra.device_id())
                .unwrap()
                .reference();
            unsealed = seal_fact(&remote, owner, body, &extra);
        }
        let other = resource_fact(&remote, owner, OTHER, vec![], root.body().metadata.clone());
        let competitor = file(&remote, owner, vec![], 4);
        let grant = remote
            .plan_history_key_grant(
                &owner.caller(&remote),
                DOMAIN,
                old_policy,
                &CanonicalSet::new(vec![member.user]),
                IntentNonce::from_bytes([0x42; 32]),
            )
            .unwrap();
        let grant = remote
            .prepare_history_key_grant(
                &owner.caller(&remote),
                &grant,
                &original_secret,
                &mut Entropy(0x43),
            )
            .unwrap();
        let first_index = if author_case == AuthorCase::Proven {
            seal_facts(&[&next, &other, &unsealed])
        } else {
            seal_facts(&[&next, &other])
        };
        let first = domain_record_with_seal(
            &remote,
            owner,
            owner,
            &manager,
            DomainChange::GrantHistory {
                grant: Box::new(grant),
            },
            &first_index,
            0x44,
        );
        for fact in [&next, &other, &unsealed] {
            remote.retain_history_candidate(fact).unwrap();
        }
        apply_sealed_domain(&mut remote, &first, &first_index);
        let second_index = HistorySealIndex::empty(DOMAIN);
        let second = domain_record_with_seal(
            &remote,
            owner,
            owner,
            &manager,
            DomainChange::SetMember {
                user: newcomer.user,
                role: Some(Role::Viewer),
            },
            &second_index,
            0x45,
        );
        let extension = successor(
            &second,
            owner,
            &manager,
            DomainChange::Seal,
            &seal_facts(&[&next]),
            0x46,
        );
        let fork = successor(
            &first,
            owner,
            &manager,
            DomainChange::SetMember {
                user: newcomer.user,
                role: Some(Role::Editor),
            },
            &second_index,
            0x47,
        );
        let removal = successor(
            &second,
            owner,
            &manager,
            DomainChange::SetMember {
                user: member.user,
                role: None,
            },
            &second_index,
            0x48,
        );
        let readd = successor(
            &removal,
            owner,
            &manager,
            DomainChange::SetMember {
                user: member.user,
                role: Some(Role::Viewer),
            },
            &second_index,
            0x49,
        );
        let device = DeviceSigningKey::generate(&mut Entropy(0x81)).unwrap();
        let enrollment = user_record(
            owner,
            owner.genesis.id(),
            DeviceChanges {
                enroll: vec![registration(owner.user, &device, 0x82)],
                retire: CanonicalSet::new(vec![]),
                next_manager: None,
            },
            0x83,
        );
        let user_manager =
            ManagementSigningKey::generate(ControlScope::User(owner.user), &mut Entropy(0x84))
                .unwrap();
        let freeze = user_record(
            owner,
            owner.genesis.id(),
            DeviceChanges {
                enroll: vec![registration(owner.user, &device, 0x82)],
                retire: CanonicalSet::new(vec![owner.device.device_id()]),
                next_manager: Some(
                    Appointment::new(
                        1,
                        Subject {
                            user: owner.user,
                            device: device.device_id(),
                        },
                        &user_manager,
                    )
                    .unwrap(),
                ),
            },
            0x85,
        );
        let mut case = Self {
            genesis,
            basis: [initial, (add_member, member_index), current],
            facts: [root, next, other, unsealed, competitor],
            records: [first, second],
            indexes: [first_index, second_index],
            original_secret,
            current_secret,
            extension,
            fork,
            recovery: None,
            freeze,
            enrollment,
            rejoin: [removal, readd],
            author_enrollment,
            author_retirement,
        };
        let pending = case.base_kernel(actors, 0, 0xf0);
        case.recovery = Some(recovery(
            &pending,
            owner,
            control(&case.basis[2].0),
            &fresh_manager(0x86),
            0x50,
        ));
        case
    }

    fn base_kernel(&self, actors: &[Actor; 3], scenario: usize, seed: u8) -> Kernel {
        let mut kernel = Kernel::new(&mut Entropy(seed)).unwrap();
        for actor in actors {
            kernel.add_identity(actor.identity()).unwrap();
        }
        if let Some(enrollment) = &self.author_enrollment {
            kernel.observe_user(enrollment).unwrap();
        }
        kernel
            .create_domain(&actors[0].caller(&kernel), &self.genesis)
            .unwrap();
        apply_sealed_domain(&mut kernel, &self.basis[0].0, &self.basis[0].1);
        kernel.retain_history_candidate(&self.facts[0]).unwrap();
        for (record, index) in &self.basis[1..] {
            apply_sealed_domain(&mut kernel, record, index);
        }
        kernel.retain_history_candidate(&self.facts[1]).unwrap();
        if matches!(scenario, 3 | 14 | 15) {
            kernel.retain_history_candidate(&self.facts[3]).unwrap();
        }
        kernel.observe_domain(DOMAIN, &self.records[0]).unwrap();
        if !matches!(scenario, 3 | 14 | 15) {
            kernel.observe_domain(DOMAIN, &self.records[1]).unwrap();
        }
        kernel
    }

    fn proofs(&self, replay: &Replay, kind: usize) -> Vec<(DomainControlId, ResourceSealProof)> {
        let authority = replay.kernel.authority(DOMAIN).unwrap();
        let resource = if kind == 3 { OTHER } else { RESOURCE };
        let step = |i: usize| (control(&self.records[i]), self.indexes[i].prove(resource));
        match kind {
            0 if replay.scenario == 7 && replay.change > 0 => vec![],
            0 if authority
                .is_control_ready(control(&self.records[0]))
                .unwrap() =>
            {
                if replay.stage == 1
                    || authority
                        .is_control_ready(control(&self.records[1]))
                        .unwrap()
                {
                    vec![]
                } else {
                    vec![step(1)]
                }
            }
            0 | 3 => {
                if replay.stage == 1 {
                    vec![step(0)]
                } else {
                    vec![step(0), step(1)]
                }
            }
            1 => vec![],
            2 => vec![step(0)],
            4 => vec![step(1)],
            _ => unreachable!("unknown proof kind"),
        }
    }
}

fn fresh_manager(seed: u8) -> ManagementSigningKey {
    ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(seed)).unwrap()
}

fn control(record: &ControlRecord<DomainProposal>) -> DomainControlId {
    DomainControlId::from_object_id(record.object_id())
}

fn rotation(kernel: &mut Kernel, owner: &Actor, manager: &ManagementSigningKey) -> SealedControl {
    let seed = u8::try_from(kernel.authority(DOMAIN).unwrap().current_phase().unwrap()).unwrap();
    let prepared = kernel
        .prepare_key_distribution(
            &owner.caller(kernel),
            DOMAIN,
            PROFILE,
            IntentNonce::from_bytes([seed; 32]),
            &DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
            &mut Entropy(seed),
        )
        .unwrap();
    let index = HistorySealIndex::empty(DOMAIN);
    let record = domain_record_with_seal(
        kernel,
        owner,
        owner,
        manager,
        DomainChange::RotateSecret {
            distribution: Box::new(prepared.distribution().clone()),
        },
        &index,
        seed,
    );
    apply_sealed_domain(kernel, &record, &index);
    (record, index)
}

fn successor(
    previous: &ControlRecord<DomainProposal>,
    owner: &Actor,
    manager: &ManagementSigningKey,
    change: DomainChange,
    index: &HistorySealIndex,
    nonce: u8,
) -> ControlRecord<DomainProposal> {
    let mut body = previous.request.body.clone();
    body.predecessor = control(previous);
    body.nonce = IntentNonce::from_bytes([nonce; 32]);
    body.action = DomainProposal {
        change,
        seal: index.commitment(),
    };
    ControlRecord::sign(
        SignedRequest::sign(body, &owner.device).unwrap(),
        previous.host,
        manager,
    )
    .unwrap()
}

struct Replay {
    kernel: Kernel,
    caller: Caller,
    scenario: usize,
    stage: i64,
    change: i64,
    material: bool,
    handle: Option<FileReadHandle>,
    peer_file: Option<ReplicaFileView>,
    generation: u64,
    result: i64,
    history: i64,
    replica: Option<(AuthenticatedConnection, DeviceSession)>,
    incoming: Option<(AuthenticatedConnection, DeviceSession)>,
    session_entropy: Entropy,
}

impl Replay {
    fn new(case: &Case, actors: &[Actor; 3], scenario: usize) -> Self {
        let kernel = case.base_kernel(actors, scenario, 0xf0);
        let caller = actors[actor(scenario)].caller(&kernel);
        let generation = kernel.authority(DOMAIN).unwrap().generation();
        Self {
            kernel,
            caller,
            scenario,
            stage: if matches!(scenario, 3 | 14 | 15) {
                1
            } else {
                2
            },
            change: 0,
            material: false,
            handle: None,
            peer_file: None,
            generation,
            result: -1,
            history: -1,
            replica: None,
            incoming: None,
            session_entropy: Entropy(0x90),
        }
    }

    fn apply(&mut self, case: &Case, actors: &[Actor; 3], event: Event, line: usize) {
        assert_eq!(event[2..], [0, 0], "unknown read payload");
        let checkpoint = self.kernel.control_checkpoint();
        let before = self.state(case, actors);
        self.history = -1;
        self.result = match event[0] {
            1 => {
                assert!(self.scenario <= 4);
                self.kernel
                    .retain_history_candidate(&case.facts[2])
                    .unwrap();
                1
            }
            2 => {
                assert_eq!((self.scenario, self.stage), (3, 1));
                self.kernel
                    .observe_domain(DOMAIN, &case.records[1])
                    .unwrap();
                self.stage = 2;
                1
            }
            3 => {
                assert!([1, 4].contains(&self.scenario));
                let secret = self
                    .kernel
                    .history_material_evidence(&self.caller, DOMAIN, control(&case.records[0]))
                    .unwrap()
                    .decrypt(&actors[1].receiving)
                    .unwrap();
                assert!(secret.same_secret(&case.original_secret));
                self.material = true;
                1
            }
            4 | 5 => {
                assert!(self.scenario <= 4);
                let index = usize::from(event[0] == 5);
                match self.kernel.finish_domain(
                    DOMAIN,
                    control(&case.records[index]),
                    &case.indexes[index],
                ) {
                    Ok(()) => 1,
                    Err(error) => rejected(error, line),
                }
            }
            6..=8 => self.read(case, actors, event, line),
            9 => {
                assert!(self.handle.is_some());
                i64::from(self.fragment_ok())
            }
            10 => {
                assert!(self.scenario >= 5 && self.change == 0);
                self.disturb(case, actors);
                self.change = 1;
                1
            }
            11 => {
                assert_eq!((self.scenario, self.change), (10, 1));
                self.caller = self
                    .kernel
                    .unlock(actors[0].subject(), &actors[0].device)
                    .unwrap();
                self.change = 2;
                1
            }
            12 => match self.kernel.open_phase_secret_handle(&self.caller, DOMAIN) {
                Ok(_) => 1,
                Err(error) => rejected(error, line),
            },
            13 => self.intake(case, actors, line),
            14 => match self.kernel.phase_material_evidence(&self.caller, DOMAIN) {
                Ok(evidence) => {
                    let source = evidence.binding.clone();
                    let secret = evidence
                        .decrypt(&actors[actor(self.scenario)].receiving)
                        .unwrap();
                    assert!(secret.same_secret(&case.current_secret));
                    self.kernel
                        .check_phase_material_observation(
                            actors[actor(self.scenario)].subject(),
                            &source,
                        )
                        .unwrap();
                    self.material = true;
                    1
                }
                Err(error) => rejected(error, line),
            },
            15 => {
                let policy = control(&case.records[0]);
                match self
                    .kernel
                    .phase_material_evidence_at(&self.caller, DOMAIN, policy)
                {
                    Ok(evidence) => {
                        let source = evidence.binding.clone();
                        let secret = evidence
                            .decrypt(&actors[actor(self.scenario)].receiving)
                            .unwrap();
                        assert!(secret.same_secret(&case.current_secret));
                        self.kernel
                            .check_phase_material_observation_at(
                                actors[actor(self.scenario)].subject(),
                                policy,
                                &source,
                            )
                            .unwrap();
                        self.material = true;
                        1
                    }
                    Err(error) => rejected(error, line),
                }
            }
            _ => panic!("unknown resource-read event {event:?}"),
        };
        if ![6, 7, 8].contains(&event[0]) {
            assert_eq!(event[1], 0, "unknown read argument");
        }
        if [6, 7, 8, 9, 12, 13, 14, 15].contains(&event[0]) || self.result == 0 {
            assert_eq!(
                self.kernel.control_checkpoint(),
                checkpoint,
                "read/rejection changed authority at trace line {line}"
            );
            assert_eq!(
                self.state(case, actors),
                before,
                "read/rejection changed retained evidence at trace line {line}"
            );
        }
    }

    fn intake(&mut self, case: &Case, actors: &[Actor; 3], line: usize) -> i64 {
        if self.incoming.as_ref().is_none_or(|(connection, session)| {
            self.kernel
                .check_device_session(session, connection)
                .is_err()
        }) {
            let local = actor(self.scenario);
            let peer = usize::from(local == 0);
            match device_session(
                &self.kernel,
                &actors[local],
                &actors[peer],
                &mut self.session_entropy,
            ) {
                Ok(link) => self.incoming = Some(link),
                Err(RuleError::DeviceRetired) => {
                    assert_eq!((self.scenario, self.change), (8, 1));
                    return 0;
                }
                Err(error) => return rejected(error, line),
            }
        }
        let (connection, session) = self.incoming.as_ref().unwrap();
        let intake = match self.kernel.open_replica_intake(
            session,
            connection,
            ResourceRef {
                domain: DOMAIN,
                resource: RESOURCE,
            },
        ) {
            Ok(intake) => intake,
            Err(error) => return rejected(error, line),
        };
        let unknown = FactId::from_object_id(ObjectId::from_bytes([0xff; 32]));
        assert_eq!(
            self.kernel.missing_replica_facts(
                &intake,
                connection,
                &CanonicalSet::new(vec![case.facts[0].id(), case.facts[1].id(), unknown]),
            ),
            Ok(CanonicalSet::new(vec![unknown])),
            "replica incoming diff at line {line}",
        );
        let fact = &case.facts[version(self.scenario)];
        let candidate =
            self.kernel
                .check_replica_candidate(&intake, connection, fact.id(), fact.original());
        let proofs = case.proofs(self, 0);
        let local = self.kernel.open_file_read(
            &self.caller,
            FileReadRequest {
                target: intake.target(),
                version: fact.id(),
                proofs: &proofs,
            },
        );
        let body = self
            .kernel
            .open_replica_file_intake(intake, connection, fact.id(), &proofs);
        assert_eq!(
            local.is_ok(),
            body.is_ok(),
            "replica receiving file gate at line {line}"
        );
        if let Ok(local) = local {
            assert_eq!(
                self.kernel
                    .replica_file_intake_content(&body.unwrap(), connection),
                Ok(&self.kernel.read_file_version(&local).unwrap().content)
            );
        }
        2 + match candidate {
            Ok(status) => {
                assert_eq!(status, ReplicaCandidateStatus::Retained);
                1
            }
            Err(error) => rejected(error, line),
        }
    }

    fn read(&mut self, case: &Case, actors: &[Actor; 3], event: Event, line: usize) -> i64 {
        let proofs = case.proofs(self, argument(event[1], 5));
        let fact = &case.facts[version(self.scenario)];
        // The transport/session model checks authentication independently.
        // Here an authenticated peer must get exactly the existing read gates,
        // without making a remote Caller or filtering a different history.
        let replica = self.replica_view(actors, &proofs);
        let replica_fact = replica.as_ref().ok().and_then(|view| {
            self.kernel
                .replica_fact(view, &self.replica.as_ref().unwrap().0, fact.id())
                .ok()
        });
        if let Some(original) = replica_fact {
            assert_eq!(original, fact.original());
        }
        if event[0] == 6 {
            let peer_file = replica.and_then(|view| {
                self.kernel.open_replica_file_view(
                    view,
                    &self.replica.as_ref().unwrap().0,
                    fact.id(),
                )
            });
            let result = self.kernel.open_file_read(
                &self.caller,
                FileReadRequest {
                    target: ResourceRef {
                        domain: DOMAIN,
                        resource: RESOURCE,
                    },
                    version: fact.id(),
                    proofs: &proofs,
                },
            );
            assert_eq!(
                result.is_ok(),
                replica_fact.is_some(),
                "replica file gate at line {line}"
            );
            assert_eq!(
                result.is_ok(),
                peer_file.is_ok(),
                "replica fixed-version gate at line {line}"
            );
            return match result {
                Ok(handle) => {
                    assert_eq!(
                        self.kernel.read_file_version(&handle),
                        Ok(file_version(fact))
                    );
                    let peer_file = peer_file.unwrap();
                    assert_eq!(
                        self.kernel
                            .replica_file_content(&peer_file, &self.replica.as_ref().unwrap().0),
                        Ok(&file_version(fact).content)
                    );
                    self.handle = Some(handle);
                    self.peer_file = Some(peer_file);
                    1
                }
                Err(error) => rejected(error, line),
            };
        }
        let scope = self
            .kernel
            .open_read(&self.caller, DOMAIN, RESOURCE, &proofs);
        assert_eq!(
            scope.is_ok(),
            replica.is_ok(),
            "replica scope gate at line {line}"
        );
        let scope = match scope {
            Ok(scope) => scope,
            Err(error) => return rejected(error, line),
        };
        if event[0] == 7 {
            let result = self.kernel.read_fact(&scope, fact.id());
            assert_eq!(
                result.is_ok(),
                replica_fact.is_some(),
                "replica exact fact gate at line {line}"
            );
            return 2 + match result {
                Ok(actual) => {
                    assert_eq!(actual, fact);
                    1
                }
                Err(error) => rejected(error, line),
            };
        }
        let history = self.kernel.file_history(&scope);
        let inventory = self.kernel.replica_inventory(
            replica.as_ref().unwrap(),
            &self.replica.as_ref().unwrap().0,
            ResourceKind::File,
        );
        let snapshot = self.kernel.open_replica_inventory_snapshot(
            replica.as_ref().unwrap(),
            &self.replica.as_ref().unwrap().0,
            ResourceKind::File,
        );
        assert_eq!(
            history.is_ok(),
            inventory.is_ok(),
            "replica inventory gate at line {line}"
        );
        assert_eq!(
            history.is_ok(),
            snapshot.is_ok(),
            "replica inventory snapshot gate at line {line}"
        );
        match history {
            Ok(history) => {
                let ids = history.versions();
                let canonical = CanonicalSet::new(ids.to_vec());
                assert_eq!(
                    inventory.unwrap(),
                    canonical,
                    "replica inventory content at line {line}"
                );
                let snapshot = snapshot.unwrap();
                let connection = &self.replica.as_ref().unwrap().0;
                for fact in &case.facts {
                    let expected = canonical.as_slice().binary_search(&fact.id()).is_ok();
                    let actual =
                        self.kernel
                            .replica_inventory_fact(&snapshot, connection, fact.id());
                    if expected {
                        assert_eq!(
                            actual,
                            Ok(fact.original()),
                            "snapshot original at line {line}"
                        );
                    } else {
                        assert_eq!(
                            actual,
                            Err(RuleError::NotAuthorized),
                            "snapshot miss at line {line}"
                        );
                    }
                }
                let commitment = self
                    .kernel
                    .replica_inventory_commitment(&snapshot, connection)
                    .unwrap();
                assert_eq!(commitment.scope.target, snapshot.target());
                assert_eq!(commitment.scope.kind, ResourceKind::File);
                assert_eq!(commitment.scope.profile, PROFILE);
                assert_eq!(
                    self.kernel.authority(DOMAIN).unwrap().heads().as_slice(),
                    &[commitment.scope.control]
                );
                assert_eq!(
                    commitment,
                    InventoryIndex::new(commitment.scope, canonical.clone()).commitment(),
                    "inventory commitment at line {line}"
                );
                let root = self
                    .kernel
                    .replica_inventory_probe(&snapshot, connection, InventoryPrefix::root())
                    .unwrap();
                assert_eq!(
                    root.verify(&commitment, InventoryPrefix::root()),
                    Ok(commitment.root)
                );
                let mut cursor = snapshot.cursor();
                let mut paged = Vec::new();
                loop {
                    let page = self
                        .kernel
                        .replica_inventory_page(&snapshot, connection, &cursor, NonZeroUsize::MIN)
                        .unwrap();
                    let retry = self
                        .kernel
                        .replica_inventory_page(&snapshot, connection, &cursor, NonZeroUsize::MIN)
                        .unwrap();
                    assert_eq!(
                        page.facts, retry.facts,
                        "inventory page replay at line {line}"
                    );
                    assert_eq!(page.complete, retry.complete);
                    paged.extend_from_slice(page.facts);
                    cursor = page.next;
                    if page.complete {
                        break;
                    }
                    assert_eq!(page.facts.len(), 1);
                }
                assert_eq!(
                    paged,
                    canonical.as_slice(),
                    "paged inventory at line {line}"
                );
                let end = self
                    .kernel
                    .replica_inventory_page(&snapshot, connection, &cursor, NonZeroUsize::MAX)
                    .unwrap();
                assert!(end.complete && end.facts.is_empty());
                assert!(
                    ids.iter()
                        .all(|id| case.facts.iter().any(|fact| fact.id() == *id))
                );
                self.history = mask(case.facts.iter().map(|fact| ids.contains(&fact.id())));
                1
            }
            Err(error) => rejected(error, line),
        }
    }

    fn replica_view(
        &mut self,
        actors: &[Actor; 3],
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<ReplicaView, RuleError> {
        if self.replica.as_ref().is_none_or(|(connection, session)| {
            self.kernel
                .check_device_session(session, connection)
                .is_err()
        }) {
            let peer = actor(self.scenario);
            let local = usize::from(peer == 0);
            self.replica = Some(device_session(
                &self.kernel,
                &actors[local],
                &actors[peer],
                &mut self.session_entropy,
            )?);
        }
        let (connection, session) = self.replica.as_ref().unwrap();
        self.kernel.open_replica_view(
            session,
            connection,
            ResourceRef {
                domain: DOMAIN,
                resource: RESOURCE,
            },
            proofs,
        )
    }

    fn disturb(&mut self, case: &Case, actors: &[Actor; 3]) {
        match self.scenario {
            5 => {
                self.kernel.observe_domain(DOMAIN, &case.extension).unwrap();
            }
            6 => {
                self.kernel.observe_domain(DOMAIN, &case.fork).unwrap();
            }
            7 => {
                self.kernel
                    .recover_domain(case.recovery.as_ref().unwrap())
                    .unwrap();
            }
            8 => {
                self.kernel.observe_user(&case.freeze).unwrap();
            }
            9 => {
                self.kernel.observe_user(&case.enrollment).unwrap();
            }
            10 => {
                self.kernel.lock().unwrap();
            }
            11 => {
                self.kernel
                    .retain_history_candidate(&case.facts[4])
                    .unwrap();
            }
            12 => {
                for record in &case.rejoin {
                    self.kernel.observe_domain(DOMAIN, record).unwrap();
                }
            }
            13 => {
                self.kernel = case.base_kernel(actors, self.scenario, 0xef);
                self.caller = actors[0].caller(&self.kernel);
            }
            14 | 15 => {
                self.kernel
                    .observe_user(case.author_retirement.as_ref().unwrap())
                    .unwrap();
            }
            _ => unreachable!("no disturbance"),
        }
    }

    fn fragment_ok(&self) -> bool {
        let local = self
            .handle
            .as_ref()
            .is_some_and(|handle| self.kernel.read_file_version(handle).is_ok());
        let peer = self.peer_file.as_ref().is_some_and(|view| {
            self.kernel
                .replica_file_content(view, &self.replica.as_ref().unwrap().0)
                .is_ok()
        });
        assert_eq!(
            local, peer,
            "local and peer fixed-version invalidation differ"
        );
        local
    }

    fn state(&self, case: &Case, actors: &[Actor; 3]) -> [i64; 5] {
        let authority = self.kernel.authority(DOMAIN).unwrap();
        let retained = mask(case.facts.iter().map(|fact| {
            match self
                .kernel
                .history_seal_index(DOMAIN, &CanonicalSet::new(vec![fact.id()]))
            {
                Ok(index) => {
                    assert_eq!(index, seal_facts(&[fact]));
                    true
                }
                Err(RuleError::MissingFact(id)) if id == fact.id() => false,
                other => panic!("unexpected retained evidence probe: {other:?}"),
            }
        }));
        let completed = mask(case.records.iter().map(|record| {
            authority.has_control(control(record))
                && authority.is_control_ready(control(record)).unwrap()
        }));
        [
            retained,
            completed,
            i64::from(
                authority
                    .can_read(actors[actor(self.scenario)].user)
                    .is_ok(),
            ),
            i64::try_from(authority.generation() - self.generation).unwrap(),
            mask(
                case.facts
                    .iter()
                    .map(|fact| authority.is_confirmed(fact.id())),
            ),
        ]
    }

    fn check(&self, case: &Case, actors: &[Actor; 3], expected: Observation, line: usize) {
        let checkpoint = self.kernel.control_checkpoint();
        let state = self.state(case, actors);
        let fragment = self.fragment_ok();
        assert_eq!(
            self.kernel.control_checkpoint(),
            checkpoint,
            "fragment probe changed authority"
        );
        assert_eq!(
            self.state(case, actors),
            state,
            "fragment probe changed evidence"
        );
        let actual = [
            self.stage,
            state[0],
            state[1],
            i64::from(self.material),
            self.change,
            state[2],
            i64::from(self.handle.is_some()),
            i64::from(fragment),
            self.result,
            self.history,
            state[3],
        ];
        assert_eq!(
            actual, expected,
            "TLC resource-read conformance mismatch in scenario {} at trace line {line}",
            self.scenario
        );
        // Only a completed first control may add A/1 and B/2 confirmations;
        // authenticated paths and cached material must never create that ledger.
        assert_eq!(state[4], 1 + if state[1] & 1 == 1 { 6 } else { 0 });
    }
}

fn actor(scenario: usize) -> usize {
    match scenario {
        1 | 4 | 8 | 12 => 1,
        2 => 2,
        _ => 0,
    }
}

fn version(scenario: usize) -> usize {
    match scenario {
        0..=2 => 0,
        3 | 14 | 15 => 3,
        _ => 1,
    }
}

fn rejected(error: RuleError, line: usize) -> i64 {
    match error {
        RuleError::NotAuthorized
        | RuleError::WaitingSeal
        | RuleError::WrongScope
        | RuleError::StaleGeneration
        | RuleError::ClosedPhase
        | RuleError::ControlFork
        | RuleError::ManagementHostUnavailable
        | RuleError::Locked
        | RuleError::WaitingKeys
        | RuleError::MissingFact(_)
        | RuleError::MissingControl(_) => 0,
        other => panic!("unexpected resource-read rejection at trace line {line}: {other:?}"),
    }
}

fn mask(values: impl Iterator<Item = bool>) -> i64 {
    values
        .enumerate()
        .fold(0, |mask, (index, value)| mask | (i64::from(value) << index))
}

fn argument(value: i64, count: usize) -> usize {
    let value = usize::try_from(value).expect("negative resource-read argument");
    assert!(value < count, "unknown resource-read argument");
    value
}

#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;

#[test]
#[ignore = "requires TLC resource-read graph; run node verification/seal/check.mjs through mise"]
fn replays_tlc_resource_read_graph() {
    let path = std::env::var_os("NOOSALT_RESOURCE_READ_TRACES")
        .expect("missing TLC resource-read artifact");
    let counts = trace_replay::replay::<_, 11>(
        path,
        || {
            let actors = [Actor::new(10), Actor::new(30), Actor::new(50)];
            let cases = [
                AuthorCase::Original,
                AuthorCase::Unconfirmed,
                AuthorCase::Proven,
            ]
            .map(|author_case| Case::new(&actors, author_case));
            (actors, cases)
        },
        |(actors, cases), trace| {
            let scenario = argument(trace[0].event[1], SCENARIOS);
            let case = &cases[if scenario >= 14 { scenario - 13 } else { 0 }];
            let mut replay = Replay::new(case, actors, scenario);
            for (index, step) in trace.iter().enumerate() {
                if index > 0 {
                    replay.apply(case, actors, step.event, step.line);
                }
                replay.check(case, actors, step.observation, step.line);
            }
        },
    );
    assert!(
        counts.traces > SCENARIOS && counts.transitions > 0,
        "empty TLC resource-read replay"
    );
    println!(
        "Replayed {} TLC traces and {} resource-read transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
