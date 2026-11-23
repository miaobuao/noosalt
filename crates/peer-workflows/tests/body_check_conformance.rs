#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]
#![cfg(not(target_arch = "wasm32"))]

use peer_workflows::{
    ControlEvidence, FileBodyCheck, ResourceSession, ValidatedFileContentClosure,
    ValidatedFileRecoveryClosure, ValidatedFileRecoveryMaterial,
};
use protocol_crypto::{DomainIndexKey, ObjectKey};
use protocol_types::{FactId, ObjectId, ResourceRef};
use replica_kernel::files::{FileContentRef, SignedResourceFact};
use replica_kernel::objects::{
    ChunkDescriptor, ManifestNode, ManifestPosition, ValidatedFileBodyClosure, seal_chunk,
    seal_manifest,
};
use replica_kernel::repository::RepositoryError;
use replica_kernel::{Caller, FileReadRequest, Kernel};

#[path = "support/file_body.rs"]
mod file_body;
mod support;
#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;

use file_body::{Body, cache, retain, selected};
use support::imports::index;
use support::objects::CountObjects;
use support::*;

struct Scenario {
    body: Body,
    version: FactId,
    competing: SignedResourceFact,
    repository: TestRepository,
    private_history: bool,
    facts: Vec<SignedResourceFact>,
}

impl Scenario {
    fn ids(&self) -> Vec<ObjectId> {
        std::iter::once(self.body.root.id())
            .chain(self.body.chunks.iter().map(|chunk| chunk.id()))
            .collect()
    }

    fn mask(&self, objects: impl IntoIterator<Item = ObjectId>) -> i64 {
        let ids = self.ids();
        objects
            .into_iter()
            .map(|id| {
                1 << ids
                    .iter()
                    .position(|expected| *expected == id)
                    .expect("foreign body-check object")
            })
            .sum()
    }
}

struct Fixtures {
    actor: Actor,
    reader: Actor,
    key: DomainIndexKey,
    scenarios: Vec<Scenario>,
}

impl Fixtures {
    fn new() -> Self {
        let actor = Actor::new(10);
        let reader = Actor::new(30);
        let (session, manager) = setup_ready(&[&actor, &reader]);
        let base = session.into_repository();
        let key = index();
        let mut entropy = Entropy(0x60);
        let mut scenarios = Vec::new();
        for scenario in 0..4 {
            let repository = TestRepository::default();
            *repository.records.borrow_mut() = base.records.borrow().clone();
            let mut session =
                ResourceSession::open(repository.clone(), STORE, store_key(), &mut entropy)
                    .unwrap();
            let mut facts = Vec::new();
            if scenario == 3 {
                let old_body = file_body::body(&[], &mut entropy);
                let old = retain(&mut session, &actor, vec![], old_body.content, &mut entropy);
                set_member_ready(
                    &mut session,
                    &actor,
                    &manager,
                    reader.subject.user,
                    Some(replica_kernel::authority::Role::Viewer),
                    vec![old.id()],
                    1,
                );
                facts.push(old.original().clone());
            }
            let body = if scenario == 0 {
                file_body::body(&[], &mut entropy)
            } else {
                let chunk = seal_chunk(&key, b"\0\xffbody", &mut entropy).unwrap();
                let second = ChunkDescriptor::new(
                    chunk.descriptor.binding(),
                    ObjectKey::from_bytes(if scenario != 2 {
                        *chunk.descriptor.key().expose_secret()
                    } else {
                        [0xff; 32]
                    }),
                    chunk.descriptor.fingerprint(),
                )
                .unwrap();
                let root = seal_manifest(
                    DOMAIN,
                    &ManifestNode::Leaf(vec![chunk.descriptor, second]),
                    ManifestPosition::Root,
                    &mut entropy,
                )
                .unwrap();
                Body {
                    content: FileContentRef::new(root.descriptor).unwrap(),
                    chunks: vec![chunk.object],
                    root: root.object,
                }
            };
            cache(
                &mut session,
                &mut CountObjects::default(),
                &body,
                &mut entropy,
            );
            let version = retain(
                &mut session,
                &actor,
                facts.iter().map(|original| original.id()).collect(),
                body.content.clone(),
                &mut entropy,
            );
            facts.push(version.original().clone());
            let version = version.id();
            facts.sort_by_key(|original| original.id());
            let caller = actor.caller(session.kernel().unwrap());
            session
                .cache_current_domain_index_key(&caller, DOMAIN, &actor.receiving, &mut entropy)
                .unwrap();
            let snapshot = TestRepository::default();
            *snapshot.records.borrow_mut() = repository.records.borrow().clone();
            let replacement = file_body::body(&[], &mut entropy);
            let competing = retain(
                &mut session,
                &actor,
                vec![],
                replacement.content,
                &mut entropy,
            )
            .original()
            .clone();
            scenarios.push(Scenario {
                body,
                version,
                competing,
                repository: snapshot,
                private_history: scenario == 3,
                facts,
            });
        }
        Self {
            actor,
            reader,
            key,
            scenarios,
        }
    }
}

enum Evidence {
    Body(ValidatedFileBodyClosure),
    Content(ValidatedFileContentClosure),
    Material(ValidatedFileRecoveryMaterial),
    Closure(ValidatedFileRecoveryClosure),
}

impl Evidence {
    fn body(&self) -> &ValidatedFileBodyClosure {
        match self {
            Self::Body(body) => body,
            Self::Content(content) => content.body(),
            Self::Material(material) => material.content().body(),
            Self::Closure(closure) => closure.content().body(),
        }
    }
}

struct Replay<'a> {
    session: ResourceSession<TestRepository>,
    repository: TestRepository,
    objects: CountObjects,
    caller: Caller,
    unrelated_user: protocol_types::UserId,
    check: Option<FileBodyCheck<'a>>,
    position: i64,
    result: i64,
    value: i64,
    reads: i64,
    proof: Option<Evidence>,
    status: i64,
}

impl<'a> Replay<'a> {
    fn new(fixtures: &'a Fixtures, scenario: &Scenario) -> Self {
        let repository = TestRepository::default();
        *repository.records.borrow_mut() = scenario.repository.records.borrow().clone();
        let mut session =
            ResourceSession::open(repository.clone(), STORE, store_key(), &mut Entropy(0xd0))
                .unwrap();
        let mut objects = CountObjects::default();
        for object in std::iter::once(&scenario.body.root).chain(&scenario.body.chunks) {
            objects
                .inner
                .bytes
                .borrow_mut()
                .insert(object.id(), object.clone());
        }
        let actor = if scenario.private_history {
            &fixtures.reader
        } else {
            &fixtures.actor
        };
        let caller = actor.caller(session.kernel().unwrap());
        let check = session
            .open_file_body_check(
                &mut objects,
                &caller,
                FileReadRequest {
                    target: ResourceRef {
                        domain: DOMAIN,
                        resource: RESOURCE,
                    },
                    version: scenario.version,
                    proofs: &[],
                },
                &fixtures.key,
            )
            .unwrap();
        Self {
            session,
            repository,
            objects,
            caller,
            unrelated_user: fixtures.reader.subject.user,
            check: Some(check),
            position: 0,
            result: -1,
            value: -1,
            reads: 0,
            proof: None,
            status: 0,
        }
    }

    fn observation(&self, scenario: &Scenario) -> [i64; 8] {
        let plan = self
            .session
            .retention()
            .unwrap()
            .evaluate(&selected(&scenario.body))
            .unwrap();
        [
            i64::from(self.check.is_some()),
            self.position,
            scenario.mask(plan.objects()),
            self.result,
            self.value,
            self.reads,
            self.proof.as_ref().map_or(0, |proof| {
                scenario.mask(proof.body().objects().as_slice().iter().copied())
            }),
            self.status,
        ]
    }

    fn apply(&mut self, scenario: &Scenario, [action, kind, _, _]: [i64; 4]) {
        let before = self.objects.reads.get();
        let repository = self.repository.records.borrow().clone();
        self.value = -1;
        match action {
            1 => {
                let ids = scenario.ids();
                let id = ids[usize::try_from(self.position).unwrap().min(ids.len() - 1)];
                let original = if kind == 2 {
                    let mut bytes = self.objects.inner.bytes.borrow_mut();
                    let original = bytes[&id].clone();
                    bytes.get_mut(&id).unwrap().ciphertext[0] ^= 1;
                    Some(original)
                } else {
                    None
                };
                if kind == 1 {
                    self.objects
                        .read_error
                        .set(Some(RepositoryError::Unavailable));
                }
                let result = self.session.check_file_body(
                    &self.objects,
                    &self.caller,
                    self.check.as_mut().unwrap(),
                );
                self.objects.read_error.take();
                if let Some(original) = original {
                    self.objects.inner.bytes.borrow_mut().insert(id, original);
                }
                self.result = i64::from(result.is_ok());
                if let Ok(Some(actual)) = result {
                    assert_eq!(actual, id);
                    self.value = self.position;
                    self.position += 1;
                }
            }
            2 => {
                let check = self.check.take().unwrap();
                let result = match kind {
                    0 => self
                        .session
                        .finish_file_body_check(&self.objects, &self.caller, check)
                        .map(Evidence::Body),
                    1 => self
                        .session
                        .finish_file_content_check(&self.objects, &self.caller, check)
                        .map(Evidence::Content),
                    2 => self
                        .session
                        .finish_file_recovery_material_check(&self.objects, &self.caller, check)
                        .map(Evidence::Material),
                    3 => self
                        .session
                        .finish_file_recovery_closure_check(&self.objects, &self.caller, check)
                        .map(Evidence::Closure),
                    _ => panic!("unknown finish kind"),
                };
                self.result = i64::from(result.is_ok());
                if let Ok(proof) = result {
                    let content = match &proof {
                        Evidence::Body(_) => None,
                        Evidence::Content(content) => Some(content),
                        Evidence::Material(material) => {
                            assert_eq!(material.index().expose_secret(), index().expose_secret());
                            // These bounded fixtures use one source in every
                            // accepted closure; rotations are tested separately.
                            assert_eq!(material.phases().len(), 1);
                            for original in material.content().facts() {
                                let phase = &material.phases()[0];
                                let opened = replica_kernel::files::OpenedResourceFact::open(
                                    original.clone(),
                                    phase.binding(),
                                    phase.secret(),
                                )
                                .unwrap();
                                assert_eq!(opened.original(), original);
                            }
                            Some(material.content())
                        }
                        Evidence::Closure(closure) => {
                            let material = closure.material();
                            assert_eq!(material.index().expose_secret(), index().expose_secret());
                            assert_eq!(material.phases().len(), 1);
                            let recovery_public_key = self
                                .session
                                .kernel()
                                .unwrap()
                                .identity(self.caller.subject().user)
                                .unwrap()
                                .recovery_public_key();
                            let verified = closure
                                .verify_historical(protocol_crypto::RecoveryMaterialBinding {
                                    user: self.caller.subject().user,
                                    profile: IDENTITY_PROFILE,
                                    public_key: recovery_public_key,
                                })
                                .unwrap();
                            assert_eq!(verified.version(), scenario.version);
                            let _ = verified.open_body_validation(material.index()).unwrap();
                            let mut fresh = Kernel::new(&mut Entropy(0x88)).unwrap();
                            for control in closure.controls() {
                                let transition = match control {
                                    ControlEvidence::UserGenesis(genesis) => {
                                        replica_kernel::ControlTransition::InitializeUser {
                                            genesis: genesis.clone(),
                                            expected_user: genesis.user,
                                            expected_profile: IDENTITY_PROFILE,
                                        }
                                    }
                                    ControlEvidence::UserControl(record) => {
                                        replica_kernel::ControlTransition::ObserveUser(
                                            record.clone(),
                                        )
                                    }
                                    ControlEvidence::UserRecovery(recovery) => {
                                        replica_kernel::ControlTransition::RecoverUser(
                                            recovery.clone(),
                                        )
                                    }
                                    ControlEvidence::DomainGenesis(genesis) => {
                                        replica_kernel::ControlTransition::CreateDomain(
                                            genesis.clone(),
                                        )
                                    }
                                    ControlEvidence::DomainControl(record) => {
                                        replica_kernel::ControlTransition::ObserveDomain(
                                            record.clone(),
                                        )
                                    }
                                    ControlEvidence::DomainRecovery(recovery) => {
                                        replica_kernel::ControlTransition::RecoverDomain(
                                            recovery.clone(),
                                        )
                                    }
                                };
                                fresh.apply_control(&transition).unwrap();
                            }
                            assert!(fresh.identity(self.unrelated_user).is_err());
                            assert_eq!(
                                fresh.authority(DOMAIN).unwrap().domain_index_binding(),
                                material.index_binding()
                            );
                            for original in closure.content().facts() {
                                let phase = &material.phases()[0];
                                let opened = replica_kernel::files::OpenedResourceFact::open(
                                    original.clone(),
                                    phase.binding(),
                                    phase.secret(),
                                )
                                .unwrap();
                                assert_eq!(opened.original(), original);
                                fresh.retain_history_candidate(&opened).unwrap();
                            }
                            Some(closure.content())
                        }
                    };
                    if let Some(content) = content {
                        assert_eq!(content.version(), scenario.version);
                        assert_eq!(
                            content.target(),
                            ResourceRef {
                                domain: DOMAIN,
                                resource: RESOURCE,
                            }
                        );
                        assert_eq!(content.facts(), scenario.facts);
                    }
                    let body = proof.body();
                    assert_eq!(
                        body.body().root().binding(),
                        scenario.body.content.root().binding()
                    );
                    assert_eq!(body.objects(), &selected(&scenario.body));
                    assert_eq!(
                        body.body().validated_contexts(),
                        scenario.ids().len() as u64
                    );
                    self.value = scenario.mask(body.objects().as_slice().iter().copied());
                    self.proof = Some(proof);
                }
            }
            3 => {
                self.result = i64::from(
                    self.session
                        .cancel_file_body_check(self.check.take().unwrap())
                        .is_ok(),
                );
            }
            4 => {
                drop(self.check.take().unwrap());
                self.result = 1;
            }
            5 => {
                self.session
                    .plan_collection(&selected(&scenario.body))
                    .unwrap();
                self.result = 1;
            }
            6 => {
                self.session
                    .retain_history_candidate(&scenario.competing, &mut Entropy(0xd0))
                    .unwrap();
                self.status = 1;
                self.result = 1;
            }
            7 => {
                self.session.recover(&mut Entropy(0xe0)).unwrap();
                self.status = 2;
                self.result = 1;
            }
            _ => panic!("unknown body-check action"),
        }
        self.reads = i64::try_from(self.objects.reads.get() - before).unwrap();
        assert_eq!(self.objects.recoveries, 1, "step repeated object recovery");
        assert_eq!(self.objects.inner.publications.get(), 0);
        assert_eq!(self.objects.inner.removals.get(), 0);
        if action != 6 {
            assert_eq!(*self.repository.records.borrow(), repository);
        }
    }
}

#[test]
#[ignore = "requires TLC workflow graph; run node verification/body-check/check.mjs through mise"]
fn replays_tlc_body_check_graph() {
    let path = std::env::var_os("NOOSALT_BODY_CHECK_TRACES").expect("missing body-check graph");
    let counts = trace_replay::replay::<_, 8>(path, Fixtures::new, |fixtures, trace| {
        let scenario = &fixtures.scenarios[usize::try_from(trace[0].event[1]).unwrap()];
        let mut replay = Replay::new(fixtures, scenario);
        for (index, step) in trace.iter().enumerate() {
            if index > 0 {
                replay.apply(scenario, step.event);
            }
            assert_eq!(
                replay.observation(scenario),
                step.observation,
                "body-check mismatch at line {}",
                step.line
            );
        }
    });
    assert!(counts.traces > 1 && counts.transitions > 0);
    println!(
        "Replayed {} TLC traces and {} body-check transitions on {} workers",
        counts.traces, counts.transitions, counts.workers
    );
}
