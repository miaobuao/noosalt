// Edge-covering public-API replay of a finite, read-only validation path. This
// is not an exhaustive Rust refinement proof or a proof of the commitment hash.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeSet;
use std::io::{BufRead, BufReader};

use resource_core::authority::{Authority, DomainChange, DomainProposal, DomainRecovery, Role};
use resource_core::files::OpenedResourceFact;
use resource_core::*;
use resource_crypto::{DomainIndexKey, ManagementSigningKey};
use resource_types::control::ControlScope;
use resource_types::seal::{HistorySealIndex, ResourceSealProof};
use resource_types::*;

#[allow(dead_code)]
#[path = "model/support.rs"]
mod support;
use support::*;

type Event = [i64; 4];
type Observation = [i64; 11];
type Path = Vec<(DomainControlId, ResourceSealProof)>;
type Basis = (ControlRecord<DomainProposal>, HistorySealIndex);

const OTHER_RESOURCE: ResourceId = ResourceId::from_bytes([0xb1; 32]);
const SCENARIOS: usize = 9;

struct Case {
    facts: [OpenedResourceFact; 4],
    records: [ControlRecord<DomainProposal>; 2],
    controls: [DomainControlId; 2],
    indexes: [HistorySealIndex; 2],
    fork: Option<ControlRecord<DomainProposal>>,
    paths: Vec<Path>,
    basis: Option<Basis>,
    initial_recovery: Option<DomainRecovery>,
    closing_recovery: Option<[DomainRecovery; 2]>,
}

impl Case {
    fn new(owner: &Actor, member: &Actor, scenario: usize) -> Self {
        let (mut remote, mut manager) = setup_ready(&[owner, member]);
        let first_fact = file(&remote, owner, vec![], 1);
        let old_next = file(&remote, owner, vec![first_fact.id()], 2);
        let old_child = file(&remote, owner, vec![first_fact.id()], 3);
        let other = resource_fact(
            &remote,
            owner,
            OTHER_RESOURCE,
            vec![],
            first_fact.body().metadata.clone(),
        );
        let basis = (scenario == 6).then(|| {
            remote.retain_history_candidate(&first_fact).unwrap();
            let index = seal_facts(&[&first_fact]);
            let record = domain_record_with_seal(
                &remote,
                owner,
                owner,
                &manager,
                DomainChange::Seal,
                &index,
                0x40,
            );
            apply_sealed_domain(&mut remote, &record, &index);
            (record, index)
        });
        let initial_recovery = (scenario == 7).then(|| {
            let selected = remote.authority(DOMAIN).unwrap().current_control().unwrap();
            manager = fresh_manager(0xe1);
            let record = recovery(&remote, owner, selected, &manager, 0x41);
            remote.recover_domain(&record).unwrap();
            record
        });
        let first_has_a = !matches!(scenario, 1 | 5 | 6 | 7);
        let first_index = if first_has_a {
            seal_facts(&[&first_fact, &other])
        } else {
            seal_facts(&[&other])
        };
        let first_change = if scenario == 7 {
            DomainChange::SetMember {
                user: member.user,
                role: Some(Role::Viewer),
            }
        } else {
            let prepared = remote
                .prepare_key_distribution(
                    &owner.caller(&remote),
                    DOMAIN,
                    PROFILE,
                    IntentNonce::from_bytes([0x42; 32]),
                    &DomainIndexKey::from_bytes(DOMAIN, [0x31; 32]),
                    &mut Entropy(0x42),
                )
                .unwrap();
            DomainChange::RotateSecret {
                distribution: Box::new(prepared.distribution().clone()),
            }
        };
        let first = domain_record_with_seal(
            &remote,
            owner,
            owner,
            &manager,
            first_change,
            &first_index,
            0x42,
        );
        let fork = (scenario == 8).then(|| {
            domain_record_with_seal(
                &remote,
                owner,
                owner,
                &manager,
                DomainChange::Seal,
                &first_index,
                0x43,
            )
        });
        // The remote finishes the first control only to generate legitimate
        // new-phase originals. The replay keeps those same controls pending.
        let (next, fourth) = if scenario == 7 {
            // A is absent in both leaves after recovery; these unused originals
            // retain their pre-recovery source and never enter this scenario.
            (old_next, old_child)
        } else {
            remote.retain_history_candidate(&first_fact).unwrap();
            remote.retain_history_candidate(&other).unwrap();
            apply_sealed_domain(&mut remote, &first, &first_index);
            (
                file(&remote, owner, vec![first_fact.id()], 2),
                if scenario == 4 {
                    file(&remote, owner, vec![], 3)
                } else {
                    old_child
                },
            )
        };
        let facts = [first_fact, next, other, fourth];
        let second_index = match scenario {
            1 => seal_facts(&[&facts[0]]),
            2 => seal_facts(&[&facts[0], &facts[1]]),
            3 | 4 => seal_facts(&[&facts[3]]),
            7 => HistorySealIndex::empty(DOMAIN),
            _ => seal_facts(&[&facts[1]]),
        };
        let second_change = DomainChange::SetMember {
            user: member.user,
            role: Some(if scenario == 7 {
                Role::Editor
            } else {
                Role::Viewer
            }),
        };
        let first_id = DomainControlId::from_object_id(first.object_id());
        let second = if scenario == 7 {
            // A qualified signer may transmit a successor before metadata
            // completion, while ordinary local issuance remains gated.
            ControlRecord::sign(
                SignedRequest::sign(
                    Request {
                        scope: ControlScope::Domain(DOMAIN),
                        predecessor: first_id,
                        term: 10,
                        requester: owner.reference(&remote),
                        nonce: IntentNonce::from_bytes([0x44; 32]),
                        action: DomainProposal {
                            change: second_change,
                            seal: second_index.commitment(),
                        },
                    },
                    &owner.device,
                )
                .unwrap(),
                owner.reference(&remote),
                &manager,
            )
            .unwrap()
        } else {
            domain_record_with_seal(
                &remote,
                owner,
                owner,
                &manager,
                second_change,
                &second_index,
                0x44,
            )
        };
        let second_id = DomainControlId::from_object_id(second.object_id());
        let first_step = (first_id, first_index.prove(RESOURCE));
        let second_step = (second_id, second_index.prove(RESOURCE));
        let mut altered = first_step.clone();
        // Use available originals, so missing payloads cannot mask a skipped
        // commitment check during the public-evidence preflight.
        altered.1.facts = CanonicalSet::new(vec![facts[0].id(), facts[1].id()]);
        assert!(altered.1.verify(DOMAIN, first_index.commitment()).is_err());
        let paths = vec![
            vec![first_step.clone(), second_step.clone()],
            vec![second_step.clone()],
            vec![second_step.clone(), first_step.clone()],
            vec![first_step.clone(), first_step.clone(), second_step.clone()],
            vec![],
            fork.as_ref().map_or_else(Vec::new, |fork| {
                vec![
                    (
                        DomainControlId::from_object_id(fork.object_id()),
                        first_index.prove(RESOURCE),
                    ),
                    second_step.clone(),
                ]
            }),
            vec![
                (first_id, first_index.prove(OTHER_RESOURCE)),
                (second_id, second_index.prove(OTHER_RESOURCE)),
            ],
            vec![altered, second_step],
            vec![first_step],
        ];
        let mut case = Self {
            facts,
            records: [first, second],
            controls: [first_id, second_id],
            indexes: [first_index, second_index],
            fork,
            paths,
            basis,
            initial_recovery,
            closing_recovery: None,
        };
        if scenario != 7 {
            let mut local = case.base_kernel(owner, member);
            case.observe(&mut local);
            // Completion moves the nearest completed cut. Pre-sign both
            // exact selections; an older ready ancestor is not a valid retry.
            let manager = fresh_manager(0xe2);
            case.closing_recovery = Some([
                recovery(
                    &local,
                    owner,
                    case.records[0].request.body.predecessor,
                    &manager,
                    0x45,
                ),
                recovery(&local, owner, case.control(0), &manager, 0x46),
            ]);
        }
        case
    }

    fn base_kernel(&self, owner: &Actor, member: &Actor) -> Kernel {
        let (mut kernel, _) = setup_ready(&[owner, member]);
        if let Some((record, index)) = &self.basis {
            kernel.retain_history_candidate(&self.facts[0]).unwrap();
            apply_sealed_domain(&mut kernel, record, index);
        }
        if let Some(record) = &self.initial_recovery {
            kernel.recover_domain(record).unwrap();
        }
        kernel
    }

    fn observe(&self, kernel: &mut Kernel) {
        for record in self.records.iter().chain(self.fork.iter()) {
            assert_eq!(
                kernel.observe_domain(DOMAIN, record),
                Ok(DomainControlId::from_object_id(record.object_id()))
            );
        }
    }

    fn control(&self, index: usize) -> DomainControlId {
        self.controls[index]
    }
}

fn fresh_manager(seed: u8) -> ManagementSigningKey {
    ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(seed)).unwrap()
}

struct Replay {
    kernel: Kernel,
    scenario: usize,
    generation: u64,
    result: i64,
}

impl Replay {
    fn apply(&mut self, case: &Case, owner: &Actor, member: &Actor, event: Event, line: usize) {
        assert_eq!(event[2..], [0, 0], "unknown chain payload");
        let checkpoint = self.kernel.control_checkpoint();
        let state = self.validation_state(case, owner, member);
        self.result = match event[0] {
            1 => {
                assert_eq!(event[1], 0);
                case.observe(&mut self.kernel);
                let observed = self.kernel.control_checkpoint();
                case.observe(&mut self.kernel);
                assert_eq!(self.kernel.control_checkpoint(), observed);
                1
            }
            2 => {
                let fact = &case.facts[argument(event[1], 4)];
                assert_eq!(self.kernel.retain_history_candidate(fact), Ok(fact.id()));
                1
            }
            3 => {
                let kind = argument(event[1], 9);
                assert!(kind != 5 || self.scenario == 8, "unavailable fork");
                let path = &case.paths[kind];
                let authority = self.kernel.authority(DOMAIN).unwrap();
                let first_live = authority.pending(case.control(0)).is_some();
                let second_live = authority.pending(case.control(1)).is_some();
                let first_ready = authority.is_control_ready(case.control(0)).unwrap();
                let expected_evidence = match kind {
                    0 => first_live && second_live,
                    1 => first_ready && second_live,
                    8 => first_live,
                    _ => false,
                };
                let ids: BTreeSet<_> = path
                    .iter()
                    .flat_map(|(_, proof)| proof.facts.as_slice().iter().copied())
                    .collect();
                let originals: Vec<_> = case
                    .facts
                    .iter()
                    .enumerate()
                    .filter(|(index, fact)| {
                        ids.contains(&fact.id()) && state[0] & (1_i64 << *index) == 0
                    })
                    .map(|(_, fact)| fact.original().clone())
                    .collect();
                if kind == 1 {
                    // A single signed leaf is discoverable before its pending
                    // predecessor completes, but cannot become a chain anchor.
                    assert_eq!(
                        self.kernel
                            .missing_resource_seal_facts(DOMAIN, path[0].0, RESOURCE, &path[0].1),
                        if second_live {
                            Ok(CanonicalSet::new(
                                originals.iter().map(|original| original.id()).collect(),
                            ))
                        } else {
                            Err(RuleError::ClosedPhase)
                        },
                        "leaf discovery used the chain's completion latch at trace line {line}"
                    );
                }
                let missing = self
                    .kernel
                    .missing_resource_seal_chain_facts(DOMAIN, RESOURCE, path);
                assert_eq!(
                    missing.is_ok(),
                    expected_evidence,
                    "missing-fact plan mismatch at trace line {line}: {missing:?}"
                );
                match missing {
                    Ok(ids) => assert_eq!(
                        ids,
                        CanonicalSet::new(originals.iter().map(|original| original.id()).collect())
                    ),
                    Err(error) => {
                        rejected(error, line);
                    }
                }
                // Missing-fact planning and incremental evidence checks are
                // read-only probes on the same graph edge. Supplied originals
                // never become retained metadata or a trusted validation prefix.
                let evidence = self
                    .kernel
                    .check_resource_seal_chain_evidence(DOMAIN, RESOURCE, path, &originals);
                assert_eq!(
                    evidence.is_ok(),
                    expected_evidence,
                    "evidence mismatch in scenario {} for path {kind} at trace line {line}: {evidence:?}",
                    self.scenario
                );
                if let Err(error) = evidence {
                    rejected(error, line);
                }
                assert_eq!(
                    self.kernel.control_checkpoint(),
                    checkpoint,
                    "evidence check changed the journal at trace line {line}"
                );
                assert_eq!(
                    self.validation_state(case, owner, member),
                    state,
                    "evidence check changed metadata or access at trace line {line}"
                );
                match self
                    .kernel
                    .validate_resource_seal_chain(DOMAIN, RESOURCE, path)
                {
                    Ok(receipt) => {
                        assert!(expected_evidence);
                        assert_eq!(receipt.domain(), DOMAIN);
                        assert_eq!(receipt.resource(), RESOURCE);
                        let first = path.first().unwrap().0;
                        let base = case
                            .records
                            .iter()
                            .chain(case.fork.iter())
                            .find(|record| record.object_id() == first.object_id())
                            .unwrap()
                            .request
                            .body
                            .predecessor;
                        assert_eq!(receipt.base(), base);
                        assert_eq!(receipt.through(), path.last().unwrap().0);
                        assert_eq!(receipt.proofs(), path);
                        assert!(std::ptr::eq(receipt.proofs(), path.as_slice()));
                        1
                    }
                    Err(error) => rejected(error, line),
                }
            }
            4 => {
                assert_eq!(event[1], 0);
                match self
                    .kernel
                    .finish_domain(DOMAIN, case.control(0), &case.indexes[0])
                {
                    Ok(()) => 1,
                    Err(error) => rejected(error, line),
                }
            }
            5 => {
                assert_eq!(event[1], 0);
                let first_ready = self
                    .kernel
                    .authority(DOMAIN)
                    .unwrap()
                    .is_control_ready(case.control(0))
                    .unwrap();
                self.kernel
                    .recover_domain(
                        &case.closing_recovery.as_ref().unwrap()[usize::from(first_ready)],
                    )
                    .unwrap();
                1
            }
            _ => panic!("unknown resource-chain action {event:?}"),
        };
        if event[0] == 3 || self.result == 0 {
            assert_eq!(
                self.kernel.control_checkpoint(),
                checkpoint,
                "validation/rejection changed the journal at trace line {line}"
            );
            assert_eq!(
                self.validation_state(case, owner, member),
                state,
                "validation/rejection changed metadata or access at trace line {line}"
            );
        }
    }

    fn retained(&self, case: &Case) -> i64 {
        mask(case.facts.iter().map(|fact| {
            match self
                .kernel
                .history_seal_index(DOMAIN, &CanonicalSet::new(vec![fact.id()]))
            {
                Ok(index) => {
                    assert_eq!(index, seal_facts(&[fact]));
                    true
                }
                Err(RuleError::MissingFact(id)) if id == fact.id() => false,
                other => panic!("unexpected metadata probe: {other:?}"),
            }
        }))
    }

    fn validation_state(&self, case: &Case, owner: &Actor, member: &Actor) -> [i64; 10] {
        let authority = self.kernel.authority(DOMAIN).unwrap();
        let owner = owner.caller(&self.kernel);
        let member = member.caller(&self.kernel);
        [
            self.retained(case),
            mask(
                case.facts
                    .iter()
                    .map(|fact| authority.is_confirmed(fact.id())),
            ),
            i64::from(authority.can_read(owner.subject().user).is_ok()),
            i64::from(authority.can_read(member.subject().user).is_ok()),
            i64::from(authority.can_edit(owner.subject().user).is_ok()),
            i64::from(self.kernel.open_key_publication(&owner, DOMAIN).is_ok()),
            i64::from(
                self.kernel
                    .open_read(&member, DOMAIN, RESOURCE, &[])
                    .is_ok(),
            ),
            i64::from(
                self.kernel
                    .historical_phase_secret_source(DOMAIN, case.control(0))
                    .is_ok(),
            ),
            i64::from(
                authority.has_control(case.control(0))
                    && authority.is_control_ready(case.control(0)).unwrap(),
            ),
            i64::from(
                authority.has_control(case.control(1))
                    && authority.is_control_ready(case.control(1)).unwrap(),
            ),
        ]
    }

    fn check_boundaries(&self, case: &Case, expected: Observation, line: usize) {
        let authority = self.kernel.authority(DOMAIN).unwrap();
        let observed = expected[0] != 0;
        let recovered = expected[3] != 0;
        let base = if expected[2] == 0 {
            case.records[0].request.body.predecessor
        } else {
            case.control(0)
        };
        if !observed {
            assert_eq!(
                authority.seal_boundary_plan(case.control(1)),
                Err(RuleError::MissingControl(case.control(1).object_id()))
            );
        } else if recovered {
            assert_eq!(
                authority.seal_boundary_plan(case.control(1)),
                Err(RuleError::ClosedPhase)
            );
        } else {
            let controls = if expected[2] == 0 {
                vec![case.control(0), case.control(1)]
            } else {
                vec![case.control(1)]
            };
            assert_boundary_plan(authority, case.control(1), base, &controls, line);
        }
        if let Some(record) = &case.fork {
            let control = case.paths[5][0].0;
            if observed && !recovered {
                assert_boundary_plan(
                    authority,
                    control,
                    record.request.body.predecessor,
                    &[control],
                    line,
                );
            } else if recovered {
                assert_eq!(
                    authority.seal_boundary_plan(control),
                    Err(RuleError::ClosedPhase)
                );
            }
        }
        let anchor = if recovered {
            case.closing_recovery.as_ref().unwrap()[usize::try_from(expected[2]).unwrap()].id()
        } else {
            base
        };
        assert_boundary_plan(authority, anchor, anchor, &[], line);
    }

    fn check(&self, case: &Case, member: &Actor, expected: Observation, line: usize) {
        let checkpoint = self.kernel.control_checkpoint();
        let can_validate = self
            .kernel
            .authority(DOMAIN)
            .unwrap()
            .has_control(case.control(0))
            && self
                .kernel
                .validate_resource_seal_chain(DOMAIN, RESOURCE, &case.paths[0])
                .is_ok();
        self.check_boundaries(case, expected, line);
        assert_eq!(
            self.kernel.control_checkpoint(),
            checkpoint,
            "validation/boundary probes changed the journal at trace line {line}"
        );
        // Observe the projection after the probe as well, so a probe cannot
        // silently open admission or confirmations on a final trace node.
        let authority = self.kernel.authority(DOMAIN).unwrap();
        let observed = authority.has_control(case.control(0));
        assert_eq!(authority.has_control(case.control(1)), observed);
        let first_ready = observed && authority.is_control_ready(case.control(0)).unwrap();
        let recovered = case.closing_recovery.as_ref().is_some_and(|records| {
            records
                .iter()
                .any(|record| authority.has_control(record.id()))
        });
        let admitted = match authority.can_read(member.user) {
            Ok(()) => true,
            Err(RuleError::NotAuthorized | RuleError::ControlFork) => false,
            other => panic!("unexpected member access: {other:?}"),
        };
        let actual = [
            i64::from(observed),
            self.retained(case),
            i64::from(first_ready),
            i64::from(recovered),
            mask(
                case.facts
                    .iter()
                    .map(|fact| authority.is_confirmed(fact.id())),
            ),
            i64::from(admitted),
            i64::try_from(authority.generation() - self.generation).unwrap(),
            self.result,
            i64::from(can_validate),
            i64::from(authority.pending(case.control(0)).is_some()),
            i64::from(authority.pending(case.control(1)).is_some()),
        ];
        assert_eq!(
            actual, expected,
            "TLC resource-chain conformance mismatch in scenario {} at trace line {line}",
            self.scenario
        );
    }
}

fn assert_boundary_plan(
    authority: &Authority,
    through: DomainControlId,
    base: DomainControlId,
    controls: &[DomainControlId],
    line: usize,
) {
    let plan = authority.seal_boundary_plan(through).unwrap();
    assert_eq!(
        (plan.domain(), plan.base(), plan.through(), plan.controls()),
        (DOMAIN, base, through, controls),
        "boundary mismatch at trace line {line}"
    );
}

fn rejected(error: RuleError, line: usize) -> i64 {
    match error {
        RuleError::MissingFact(_)
        | RuleError::NonClosedSeal
        | RuleError::WrongScope
        | RuleError::InvalidResourceMetadata
        | RuleError::WaitingSeal
        | RuleError::ClosedPhase => 0,
        other => panic!("unexpected chain rejection at trace line {line}: {other:?}"),
    }
}

fn argument(value: i64, count: usize) -> usize {
    let value = usize::try_from(value).expect("negative chain argument");
    assert!(value < count, "unknown chain argument");
    value
}

fn mask(values: impl Iterator<Item = bool>) -> i64 {
    values
        .enumerate()
        .fold(0, |mask, (index, value)| mask | (i64::from(value) << index))
}

fn tuple<const N: usize>(text: &str) -> [i64; N] {
    text.split(',')
        .map(|value| value.parse::<i64>().unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .expect("invalid chain tuple length")
}

#[test]
#[ignore = "requires TLC resource-chain graph; run node verification/seal/check.mjs through mise"]
fn replays_tlc_resource_chain_graph() {
    let path = std::env::var_os("NOOSALT_RESOURCE_CHAIN_TRACES")
        .expect("missing TLC resource-chain trace artifact");
    let owner = Actor::new(10);
    let member = Actor::new(30);
    let cases: Vec<_> = (0..SCENARIOS)
        .map(|scenario| Case::new(&owner, &member, scenario))
        .collect();
    let mut replay = None;
    let mut resets = 0;
    let mut steps = 0;
    for (line, text) in BufReader::new(std::fs::File::open(path).unwrap())
        .lines()
        .enumerate()
    {
        let text = text.unwrap();
        let (event, observation) = text.split_once('\t').expect("invalid TLC chain trace line");
        let event = tuple::<4>(event);
        if event[0] == 0 {
            assert_eq!(event[2..], [0, 0], "unknown initial payload");
            let scenario = argument(event[1], SCENARIOS);
            let kernel = cases[scenario].base_kernel(&owner, &member);
            let generation = kernel.authority(DOMAIN).unwrap().generation();
            replay = Some(Replay {
                kernel,
                scenario,
                generation,
                result: -1,
            });
            resets += 1;
        } else {
            let replay = replay.as_mut().expect("chain trace without initial state");
            replay.apply(&cases[replay.scenario], &owner, &member, event, line + 1);
            steps += 1;
        }
        let replay = replay.as_ref().unwrap();
        replay.check(
            &cases[replay.scenario],
            &member,
            tuple(observation),
            line + 1,
        );
    }
    assert!(
        resets > SCENARIOS && steps > 0,
        "empty TLC resource-chain replay"
    );
    println!("Replayed {resets} TLC traces and {steps} resource-chain transitions");
}
