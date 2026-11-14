// Edge-covering replay binds the bounded seal model to public APIs; it is not
// an exhaustive Rust refinement proof or a proof of the commitment hash.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader};

use resource_core::authority::{DomainChange, DomainProposal, Role};
use resource_core::files::{OpenedResourceFact, SignedResourceFact};
use resource_core::*;
use resource_types::codec::WireValue;
use resource_types::seal::{HistorySealIndex, ResourceSealProof};
use resource_types::*;

#[allow(dead_code)]
#[path = "model/support.rs"]
mod support;
use support::*;

type Event = [i64; 4];
type Observation = [i64; 11];

const OTHER_RESOURCE: ResourceId = ResourceId::from_bytes([0xb1; 32]);
const RESOURCES: [ResourceId; 2] = [RESOURCE, OTHER_RESOURCE];
const SCENARIOS: usize = 7;

struct Case {
    index: HistorySealIndex,
    candidates: [HistorySealIndex; 3],
    originals: Vec<SignedResourceFact>,
    resource_proofs: [ResourceSealProof; 2],
    resource_originals: [Vec<SignedResourceFact>; 2],
    record: ControlRecord<DomainProposal>,
    control: DomainControlId,
    basis: Option<(ControlRecord<DomainProposal>, HistorySealIndex)>,
}

struct Fixtures {
    owner: Actor,
    member: Actor,
    facts: [OpenedResourceFact; 4],
    cases: Vec<Case>,
}

impl Fixtures {
    fn new() -> Self {
        let owner = Actor::new(10);
        let member = Actor::new(30);
        let (kernel, _) = setup_ready(&[&owner, &member]);
        let first = file(&kernel, &owner, vec![], 1);
        let next = file(&kernel, &owner, vec![first.id()], 2);
        let other = resource_fact(
            &kernel,
            &owner,
            OTHER_RESOURCE,
            vec![],
            first.body().metadata.clone(),
        );
        let conflict = file(&kernel, &owner, vec![], 3);
        let facts = [first, next, other, conflict];
        let mut cases = Vec::new();
        for scenario in 0..SCENARIOS {
            let (mut kernel, manager) = setup_ready(&[&owner, &member]);
            let basis = if matches!(scenario, 5 | 6) {
                kernel.retain_history_candidate(&facts[0]).unwrap();
                let index = seal_facts(&[&facts[0]]);
                let record = domain_record_with_seal(
                    &kernel,
                    &owner,
                    &owner,
                    &manager,
                    DomainChange::Seal,
                    &index,
                    0x40,
                );
                apply_sealed_domain(&mut kernel, &record, &index);
                Some((record, index))
            } else {
                None
            };
            // These are inputs, not a second implementation of validation.
            let claims: [Vec<usize>; 2] = match scenario {
                0 => [vec![0, 1], vec![2]],
                1 => [vec![0, 1, 2], vec![]],
                2 => [vec![0], vec![0]],
                3 | 5 => [vec![1], vec![2]],
                4 => [vec![0, 3], vec![2]],
                6 => [vec![], vec![2]],
                _ => unreachable!(),
            };
            let claims: BTreeMap<_, _> = RESOURCES
                .into_iter()
                .zip(claims)
                .filter(|(_, ids)| !ids.is_empty())
                .map(|(resource, ids)| {
                    (
                        resource,
                        CanonicalSet::new(ids.into_iter().map(|id| facts[id].id()).collect()),
                    )
                })
                .collect();
            let index = HistorySealIndex::new(DOMAIN, claims).unwrap();
            assert!(!index.commitment().is_empty(DOMAIN));
            let resource_proofs = RESOURCES.map(|resource| index.prove(resource));
            let resource_originals = resource_proofs.each_ref().map(|proof| {
                proof
                    .facts
                    .as_slice()
                    .iter()
                    .map(|id| {
                        facts
                            .iter()
                            .find(|fact| fact.id() == *id)
                            .unwrap()
                            .original()
                            .clone()
                    })
                    .collect()
            });
            let originals = index
                .facts()
                .collect::<BTreeSet<_>>()
                .into_iter()
                .map(|id| {
                    facts
                        .iter()
                        .find(|fact| fact.id() == id)
                        .unwrap()
                        .original()
                        .clone()
                })
                .collect();
            let record = domain_record_with_seal(
                &kernel,
                &owner,
                &owner,
                &manager,
                DomainChange::SetMember {
                    user: member.user,
                    role: Some(Role::Viewer),
                },
                &index,
                0x80 + u8::try_from(scenario).unwrap(),
            );
            let control = DomainControlId::from_object_id(record.object_id());
            let decoded =
                HistorySealIndex::from_canonical_bytes(&index.to_canonical_bytes()).unwrap();
            assert_eq!(decoded, index);
            let candidates = [
                decoded,
                HistorySealIndex::new(
                    DOMAIN,
                    BTreeMap::from([(
                        RESOURCE,
                        CanonicalSet::new(vec![
                            index.claims().first_key_value().unwrap().1.as_slice()[0],
                        ]),
                    )]),
                )
                .unwrap(),
                HistorySealIndex::new(
                    AccessDomainId::from_bytes([0xa1; 32]),
                    index.claims().clone(),
                )
                .unwrap(),
            ];
            for candidate in &candidates[1..] {
                assert!(!candidate.commitment().is_empty(candidate.domain()));
                assert_ne!(candidate.commitment(), index.commitment());
            }
            cases.push(Case {
                index,
                candidates,
                originals,
                resource_proofs,
                resource_originals,
                record,
                control,
                basis,
            });
        }
        Self {
            owner,
            member,
            facts,
            cases,
        }
    }

    fn reset(&self, scenario: usize) -> Replay {
        let (mut kernel, _) = setup_ready(&[&self.owner, &self.member]);
        if let Some((record, index)) = &self.cases[scenario].basis {
            kernel.retain_history_candidate(&self.facts[0]).unwrap();
            apply_sealed_domain(&mut kernel, record, index);
        }
        let generation = kernel.authority(DOMAIN).unwrap().generation();
        Replay {
            kernel,
            scenario,
            generation,
            authenticated: None,
            result: -1,
        }
    }
}

struct Replay {
    kernel: Kernel,
    scenario: usize,
    generation: u64,
    // The model remembers the actual returned index. Kernel does not store an
    // "authenticated" latch, nor must completion consume this returned value.
    authenticated: Option<HistorySealIndex>,
    result: i64,
}

impl Replay {
    fn apply(&mut self, fixtures: &Fixtures, event: Event, line: usize) {
        assert_eq!(event[2..], [0, 0], "unknown seal trace payload");
        let case = &fixtures.cases[self.scenario];
        let checkpoint = self.kernel.control_checkpoint();
        let confirmations = self.confirmations(fixtures);
        let ready = self.ready(case);
        self.result = match event[0] {
            1 => {
                assert_eq!(event[1], 0);
                assert_eq!(
                    self.kernel.observe_domain(DOMAIN, &case.record),
                    Ok(case.control)
                );
                let observed = self.kernel.control_checkpoint();
                assert_eq!(
                    self.kernel.observe_domain(DOMAIN, &case.record),
                    Ok(case.control)
                );
                assert_eq!(self.kernel.control_checkpoint(), observed);
                1
            }
            2 => {
                let proof = &case.resource_proofs[argument(event[1], 2)];
                assert_eq!(
                    proof.verify(DOMAIN, case.record.request.body.action.seal),
                    Ok(())
                );
                1
            }
            3 => {
                let mut originals = case.originals.clone();
                match argument(event[1], 3) {
                    0 => {}
                    1 => originals.clear(),
                    2 => originals.push(originals[0].clone()),
                    _ => unreachable!(),
                }
                match self
                    .kernel
                    .check_domain_completion_evidence(DOMAIN, case.control, &originals)
                {
                    Ok(index) => {
                        if ready {
                            assert_eq!(index, HistorySealIndex::empty(DOMAIN));
                        } else {
                            assert_eq!(index, case.index);
                            self.authenticated = Some(index);
                        }
                        1
                    }
                    Err(RuleError::NonClosedSeal | RuleError::InvalidChange) => 0,
                    other => panic!("unexpected evidence result at trace line {line}: {other:?}"),
                }
            }
            4 => {
                let fact = &fixtures.facts[argument(event[1], 4)];
                assert_eq!(self.kernel.retain_history_candidate(fact), Ok(fact.id()));
                assert_eq!(self.kernel.retain_history_candidate(fact), Ok(fact.id()));
                1
            }
            5 => {
                let kind = argument(event[1], 3);
                let candidate = &case.candidates[kind];
                let planned = self
                    .kernel
                    .plan_domain_completion(DOMAIN, case.control, candidate);
                if kind == 0 && !ready {
                    let unique = case.index.facts().collect::<BTreeSet<_>>().len()
                        == case.index.facts().count();
                    let resources_valid =
                        RESOURCES
                            .iter()
                            .zip(&case.resource_proofs)
                            .all(|(resource, proof)| {
                                self.kernel
                                    .validate_resource_seal(DOMAIN, case.control, *resource, proof)
                                    .is_ok()
                            });
                    assert_eq!(
                        planned.is_ok(),
                        unique && resources_valid,
                        "full/leaf validation mismatch at trace line {line}"
                    );
                }
                match planned {
                    Ok(transition) => {
                        let ControlTransition::FinishDomain {
                            domain,
                            control,
                            facts,
                        } = transition
                        else {
                            panic!("unexpected completion plan")
                        };
                        assert_eq!((domain, control), (DOMAIN, case.control));
                        if ready {
                            assert!(facts.is_empty(), "a retry must not consume additions twice");
                        } else {
                            let ids: BTreeSet<_> =
                                facts.iter().map(SignedResourceFact::id).collect();
                            assert_eq!(ids, case.index.facts().collect());
                            assert_eq!(ids.len(), facts.len(), "duplicate planned original");
                            assert_eq!(
                                self.kernel
                                    .check_domain_completion_evidence(DOMAIN, control, &facts),
                                Ok(case.index.clone())
                            );
                            for (position, original) in facts.iter().enumerate() {
                                let fact = fixtures
                                    .facts
                                    .iter()
                                    .find(|fact| fact.id() == original.id())
                                    .unwrap();
                                for parent in fact.body().parents.as_slice() {
                                    if ids.contains(parent) {
                                        assert!(
                                            facts[..position]
                                                .iter()
                                                .any(|fact| fact.id() == *parent),
                                            "completion plan must be causal"
                                        );
                                    }
                                }
                            }
                        }
                        1
                    }
                    Err(error) => rejected(error, line),
                }
            }
            6 => {
                let candidate = &case.candidates[argument(event[1], 3)];
                match self.kernel.finish_domain(DOMAIN, case.control, candidate) {
                    Ok(()) => {
                        let completed = self.kernel.control_checkpoint();
                        assert_eq!(
                            self.kernel.finish_domain(DOMAIN, case.control, candidate),
                            Ok(())
                        );
                        assert_eq!(self.kernel.control_checkpoint(), completed);
                        1
                    }
                    Err(error) => rejected(error, line),
                }
            }
            7 => {
                let resource = argument(event[1], RESOURCES.len());
                let proof = &case.resource_proofs[resource];
                match self.kernel.validate_resource_seal(
                    DOMAIN,
                    case.control,
                    RESOURCES[resource],
                    proof,
                ) {
                    Ok(receipt) => {
                        assert_eq!(receipt.domain(), DOMAIN);
                        assert_eq!(receipt.resource(), RESOURCES[resource]);
                        assert_eq!(receipt.base(), case.record.request.body.predecessor);
                        assert_eq!(receipt.additions(), &proof.facts);
                        1
                    }
                    Err(RuleError::ClosedPhase) if ready => 0,
                    Err(error) => rejected(error, line),
                }
            }
            8 => {
                let resource = argument(event[1], RESOURCES.len());
                let originals = &case.resource_originals[resource];
                let mut incremental = Vec::new();
                let mut wrong_retained_scope = false;
                for original in originals {
                    match self
                        .kernel
                        .history_seal_index(DOMAIN, &CanonicalSet::new(vec![original.id()]))
                    {
                        Ok(_) => {
                            let context = &original.encrypted.header.context;
                            wrong_retained_scope |=
                                context.domain != DOMAIN || context.resource != RESOURCES[resource];
                        }
                        Err(RuleError::MissingFact(id)) if id == original.id() => {
                            incremental.push(original.clone())
                        }
                        other => panic!("unexpected retained-original probe: {other:?}"),
                    }
                }
                assert_eq!(
                    self.kernel.missing_resource_seal_facts(
                        DOMAIN,
                        case.control,
                        RESOURCES[resource],
                        &case.resource_proofs[resource]
                    ),
                    if ready {
                        Err(RuleError::ClosedPhase)
                    } else if wrong_retained_scope {
                        Err(RuleError::WrongScope)
                    } else {
                        Ok(CanonicalSet::new(
                            incremental.iter().map(|original| original.id()).collect(),
                        ))
                    },
                    "single-leaf missing-fact plan mismatch at trace line {line}"
                );
                let exact = self.kernel.check_resource_seal_evidence(
                    DOMAIN,
                    case.control,
                    RESOURCES[resource],
                    &case.resource_proofs[resource],
                    originals,
                );
                assert_eq!(
                    self.kernel.check_resource_seal_evidence(
                        DOMAIN,
                        case.control,
                        RESOURCES[resource],
                        &case.resource_proofs[resource],
                        &incremental
                    ),
                    exact,
                    "incremental leaf evidence mismatch at trace line {line}"
                );
                match exact {
                    Ok(()) => 1,
                    Err(RuleError::ClosedPhase) if ready => 0,
                    Err(RuleError::WrongScope) => 0,
                    other => panic!(
                        "unexpected resource evidence result at trace line {line}: {other:?}"
                    ),
                }
            }
            _ => panic!("unknown seal action: {event:?}"),
        };
        if (2..=5).contains(&event[0]) || matches!(event[0], 7 | 8) || self.result == 0 || ready {
            assert_eq!(
                self.kernel.control_checkpoint(),
                checkpoint,
                "seal check/rejection/retry changed control state at trace line {line}"
            );
            assert_eq!(
                self.confirmations(fixtures),
                confirmations,
                "seal check/rejection/retry changed confirmations at trace line {line}"
            );
        }
    }

    fn ready(&self, case: &Case) -> bool {
        let authority = self.kernel.authority(DOMAIN).unwrap();
        authority.has_control(case.control) && authority.is_control_ready(case.control).unwrap()
    }

    fn confirmations(&self, fixtures: &Fixtures) -> i64 {
        let authority = self.kernel.authority(DOMAIN).unwrap();
        mask(
            fixtures
                .facts
                .iter()
                .map(|fact| authority.is_confirmed(fact.id())),
        )
    }

    fn check(&self, fixtures: &Fixtures, expected: Observation, line: usize) {
        let case = &fixtures.cases[self.scenario];
        let authority = self.kernel.authority(DOMAIN).unwrap();
        let observed = authority.has_control(case.control);
        let ready = self.ready(case);
        if let Some(index) = &self.authenticated {
            assert_eq!(index, &case.index);
        }
        let retained = mask(fixtures.facts.iter().map(|fact| {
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
        }));
        let read = match authority.can_read(fixtures.member.user) {
            Ok(()) => 1,
            Err(RuleError::NotAuthorized) => 0,
            other => panic!("unexpected member read result: {other:?}"),
        };
        let actual = [
            i64::from(observed),
            i64::from(self.authenticated.is_some()),
            retained,
            i64::from(ready),
            self.confirmations(fixtures),
            match authority.status() {
                ControlStatus::Ready => 0,
                ControlStatus::WaitingSeal => 1,
                other => panic!("unexpected seal control status: {other:?}"),
            },
            read,
            i64::try_from(authority.generation() - self.generation).unwrap(),
            self.result,
            i64::from(
                observed
                    && self
                        .kernel
                        .plan_domain_completion(DOMAIN, case.control, &case.index)
                        .is_ok(),
            ),
            i64::from(authority.pending(case.control).is_some()),
        ];
        assert_eq!(
            actual, expected,
            "TLC seal conformance mismatch at trace line {line}"
        );
    }
}

fn argument(value: i64, count: usize) -> usize {
    let value = usize::try_from(value).expect("negative trace argument");
    assert!(value < count, "unknown seal trace argument");
    value
}

// Missing metadata and malformed metadata share the abstract rejection result.
// The model deliberately does not fix cryptographic FactId sort order or which
// missing/malformed entry a production validation walk encounters first.
fn rejected(error: RuleError, line: usize) -> i64 {
    match error {
        RuleError::MissingFact(_)
        | RuleError::NonClosedSeal
        | RuleError::WrongScope
        | RuleError::InvalidResourceMetadata => 0,
        other => panic!("unexpected completion rejection at trace line {line}: {other:?}"),
    }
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
        .expect("invalid seal trace tuple length")
}

#[test]
#[ignore = "requires TLC seal graph; run node verification/seal/check.mjs through mise"]
fn replays_tlc_seal_graph() {
    let path = std::env::var_os("NOOSALT_SEAL_TRACES").expect("missing TLC seal trace artifact");
    let fixtures = Fixtures::new();
    let mut replay = None;
    let mut resets = 0;
    let mut steps = 0;
    for (line, text) in BufReader::new(std::fs::File::open(path).unwrap())
        .lines()
        .enumerate()
    {
        let text = text.unwrap();
        let (event, observation) = text.split_once('\t').expect("invalid TLC seal trace line");
        let event = tuple::<4>(event);
        if event[0] == 0 {
            assert_eq!(event[2..], [0, 0], "unknown initial payload");
            replay = Some(fixtures.reset(argument(event[1], SCENARIOS)));
            resets += 1;
        } else {
            replay
                .as_mut()
                .expect("seal trace without initial state")
                .apply(&fixtures, event, line + 1);
            steps += 1;
        }
        replay
            .as_ref()
            .unwrap()
            .check(&fixtures, tuple(observation), line + 1);
    }
    assert!(resets > SCENARIOS && steps > 0, "empty TLC seal replay");
    println!("Replayed {resets} TLC traces and {steps} seal transitions");
}
