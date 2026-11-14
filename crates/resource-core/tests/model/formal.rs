// Edge-covering public API replay is a conformance check, not an exhaustive
// enumeration of Rust histories or a proof of implementation refinement.
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};

use resource_core::authority::{DomainChange, DomainProposal, DomainRecovery, Role};
use resource_core::*;
use resource_crypto::ManagementSigningKey;
use resource_types::control::ControlScope;
use resource_types::*;

use super::support::*;

type Event = [i64; 4];
type Observation = [i64; 11];

struct Node {
    id: DomainControlId,
    manager: usize,
    term: u64,
    parents: Vec<usize>,
}

struct Replay {
    kernel: Kernel,
    nodes: Vec<Node>,
    generation: u64,
}

struct Fixtures {
    owner: Actor,
    member: Actor,
    managers: Vec<ManagementSigningKey>,
    records: BTreeMap<(DomainControlId, i64, usize), ControlRecord<DomainProposal>>,
    recoveries: BTreeMap<(Vec<DomainControlId>, DomainControlId, usize), DomainRecovery>,
}

impl Fixtures {
    fn new(controls: usize) -> Self {
        let mut entropy = Entropy(0x60);
        // The first key matches setup's fixed initial domain manager.
        let mut managers = vec![
            ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut Entropy(0xe0))
                .unwrap(),
        ];
        managers.extend((1..=controls + 1).map(|_| {
            ManagementSigningKey::generate(ControlScope::Domain(DOMAIN), &mut entropy).unwrap()
        }));
        Self {
            owner: Actor::new(10),
            member: Actor::new(30),
            managers,
            records: BTreeMap::new(),
            recoveries: BTreeMap::new(),
        }
    }

    fn reset(&self, initial: i64) -> Replay {
        let (mut kernel, manager) = setup(&[&self.owner, &self.member]);
        if initial == 2 {
            // The ready baseline may contain an established member. Its setup
            // history is outside the bounded graph, not an alternate kernel.
            let record = domain_record(
                &kernel,
                &self.owner,
                &self.owner,
                &manager,
                DomainChange::SetMember {
                    user: self.member.user,
                    role: Some(Role::Editor),
                },
                vec![],
                0xe1,
            );
            apply_domain(&mut kernel, &record);
        } else {
            assert_eq!(initial, 0);
        }
        let authority = kernel.authority(DOMAIN).unwrap();
        Replay {
            nodes: vec![Node {
                id: authority.current_control().unwrap(),
                manager: 0,
                term: 0,
                parents: vec![],
            }],
            generation: authority.generation(),
            kernel,
        }
    }

    fn record(
        &mut self,
        replay: &Replay,
        parent: usize,
        role: i64,
    ) -> ControlRecord<DomainProposal> {
        let node = &replay.nodes[parent];
        let ordinal = replay.nodes.len();
        self.records
            .entry((node.id, role, ordinal))
            .or_insert_with(|| {
                let request = Request {
                    scope: ControlScope::Domain(DOMAIN),
                    predecessor: node.id,
                    term: node.term,
                    requester: self.owner.reference(&replay.kernel),
                    nonce: nonce(ordinal),
                    action: DomainProposal {
                        change: DomainChange::SetMember {
                            user: self.member.user,
                            role: match role {
                                0 => None,
                                1 => Some(Role::Viewer),
                                2 => Some(Role::Editor),
                                _ => panic!("invalid modeled role"),
                            },
                        },
                        seal: resource_types::seal::HistorySeal::empty(DOMAIN),
                    },
                };
                ControlRecord::sign(
                    SignedRequest::sign(request, &self.owner.device).unwrap(),
                    self.owner.reference(&replay.kernel),
                    &self.managers[node.manager],
                )
                .unwrap()
            })
            .clone()
    }

    fn recovery(
        &mut self,
        replay: &Replay,
        parents: Vec<usize>,
        selected: usize,
    ) -> DomainRecovery {
        let parents: Vec<_> = parents.iter().map(|i| replay.nodes[*i].id).collect();
        let selected = replay.nodes[selected].id;
        let ordinal = replay.nodes.len();
        self.recoveries
            .entry((parents.clone(), selected, ordinal))
            .or_insert_with(|| {
                DomainRecovery::sign(
                    DomainRecovery {
                        domain: DOMAIN,
                        owner: self.owner.user,
                        parents: CanonicalSet::new(parents),
                        selected,
                        manager: Appointment::new(
                            ordinal as u64 * 10,
                            self.owner.subject(),
                            &self.managers[ordinal],
                        )
                        .unwrap(),
                        host: self.owner.reference(&replay.kernel),
                        nonce: nonce(ordinal),
                        signature: Ed25519Signature::from_bytes([0; 64]),
                    },
                    &self.owner.root,
                )
                .unwrap()
            })
            .clone()
    }

    fn apply(&mut self, replay: &mut Replay, event: Event) {
        let index = usize::try_from(event[1]).unwrap();
        match event[0] {
            1 => {
                let record = self.record(replay, index, event[2]);
                let id = replay.kernel.observe_domain(DOMAIN, &record).unwrap();
                assert_eq!(replay.kernel.observe_domain(DOMAIN, &record), Ok(id));
                replay.nodes.push(Node {
                    id,
                    manager: replay.nodes[index].manager,
                    term: replay.nodes[index].term,
                    parents: vec![index],
                });
            }
            2 => replay
                .kernel
                .finish_domain(
                    DOMAIN,
                    replay.nodes[index].id,
                    &resource_types::seal::HistorySealIndex::empty(DOMAIN),
                )
                .unwrap(),
            3 => {
                let parents = indices(event[1], replay.nodes.len());
                let recovery =
                    self.recovery(replay, parents.clone(), usize::try_from(event[2]).unwrap());
                let id = replay.kernel.recover_domain(&recovery).unwrap();
                assert_eq!(replay.kernel.recover_domain(&recovery), Ok(id));
                replay.nodes.push(Node {
                    id,
                    manager: replay.nodes.len(),
                    term: recovery.manager.term,
                    parents,
                });
            }
            _ => panic!("unknown model event {event:?}"),
        }
    }
}

impl Replay {
    fn check(&mut self, fixtures: &mut Fixtures, expected: Observation, line: usize) {
        let authority = self.kernel.authority(DOMAIN).unwrap();
        let status = match authority.status() {
            ControlStatus::Ready => 0,
            ControlStatus::WaitingSeal => 1,
            ControlStatus::Fork => 2,
        };
        let heads = authority.heads();
        let heads = mask(
            heads
                .as_slice()
                .iter()
                .map(|head| self.nodes.iter().position(|node| node.id == *head).unwrap()),
        );
        let pending = mask(
            self.nodes
                .iter()
                .enumerate()
                .filter_map(|(i, node)| authority.pending(node.id).is_some().then_some(i)),
        );
        let actual = [
            status,
            permission(authority.can_read(fixtures.member.user)),
            permission(authority.can_edit(fixtures.member.user)),
            permission(authority.can_read(fixtures.owner.user)),
            permission(authority.can_edit(fixtures.owner.user)),
            match authority.current_phase() {
                Ok(phase) => i64::try_from(phase).unwrap(),
                Err(RuleError::WaitingSeal | RuleError::ControlFork) => -1,
                other => panic!("unexpected phase result: {other:?}"),
            },
            heads,
            pending,
            // Ready state is checked by public completion probes below.
            expected[8],
            i64::try_from(self.nodes.len()).unwrap(),
            i64::try_from(authority.generation() - self.generation).unwrap(),
        ];
        assert_eq!(
            actual, expected,
            "TLC conformance mismatch at trace line {line}"
        );
        let generation = authority.generation();
        for index in 0..self.nodes.len() {
            let id = self.nodes[index].id;
            if expected[8] & (1 << index) != 0 {
                assert_eq!(
                    self.kernel.finish_domain(
                        DOMAIN,
                        id,
                        &resource_types::seal::HistorySealIndex::empty(DOMAIN)
                    ),
                    Ok(())
                );
            } else if pending & (1 << index) == 0 {
                assert_eq!(
                    self.kernel.finish_domain(
                        DOMAIN,
                        id,
                        &resource_types::seal::HistorySealIndex::empty(DOMAIN)
                    ),
                    Err(RuleError::ClosedPhase)
                );
                let record = fixtures.record(self, index, 1);
                assert_eq!(
                    self.kernel.observe_domain(DOMAIN, &record),
                    Err(RuleError::ClosedPhase)
                );
            } else if self.nodes[index]
                .parents
                .iter()
                .any(|p| expected[8] & (1 << p) == 0)
            {
                assert_eq!(
                    self.kernel.finish_domain(
                        DOMAIN,
                        id,
                        &resource_types::seal::HistorySealIndex::empty(DOMAIN)
                    ),
                    Err(RuleError::WaitingSeal)
                );
            }
        }
        if heads & 1 == 0 {
            let invalid = fixtures.recovery(self, indices(heads | 1, self.nodes.len()), 0);
            assert_eq!(
                self.kernel.recover_domain(&invalid),
                Err(RuleError::StaleRecovery),
                "an extra ancestor must not smuggle an older recovery base"
            );
        }
        assert_eq!(
            self.kernel.authority(DOMAIN).unwrap().generation(),
            generation
        );
    }
}

fn nonce(ordinal: usize) -> IntentNonce {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&(ordinal as u64).to_be_bytes());
    IntentNonce::from_bytes(bytes)
}

fn permission(result: Result<(), RuleError>) -> i64 {
    match result {
        Ok(()) => 0,
        Err(RuleError::NotAuthorized) => 1,
        Err(RuleError::WaitingSeal) => 2,
        Err(RuleError::ControlFork) => 3,
        other => panic!("unexpected permission result: {other:?}"),
    }
}

fn mask(indices: impl Iterator<Item = usize>) -> i64 {
    indices.fold(0, |mask, index| {
        mask | 1_i64.checked_shl(index.try_into().unwrap()).unwrap()
    })
}

fn indices(mask: i64, count: usize) -> Vec<usize> {
    assert!(mask >= 0 && mask >> count == 0, "invalid model bitset");
    (0..count)
        .filter(|index| mask & (1 << index) != 0)
        .collect()
}

fn tuple<const N: usize>(text: &str) -> [i64; N] {
    text.split(',')
        .map(|value| value.parse::<i64>().unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .expect("invalid trace tuple length")
}

#[test]
#[ignore = "requires TLC state graph; run mise run check-formal"]
fn replays_tlc_authority_graph() {
    let path = std::env::var_os("NOOSALT_AUTHORITY_TRACES").expect("missing TLC trace artifact");
    let controls: usize = std::env::var("NOOSALT_AUTHORITY_CONTROLS")
        .expect("missing TLC model bound")
        .parse()
        .unwrap();
    let mut fixtures = Fixtures::new(controls);
    let mut replay = None;
    let mut resets = 0;
    let mut steps = 0;
    for (line, text) in BufReader::new(std::fs::File::open(path).unwrap())
        .lines()
        .enumerate()
    {
        let text = text.unwrap();
        let (event, observation) = text.split_once('\t').expect("invalid TLC trace line");
        let event = tuple::<4>(event);
        if event[0] == 0 {
            replay = Some(fixtures.reset(event[1]));
            resets += 1;
        } else {
            fixtures.apply(replay.as_mut().expect("trace without initial state"), event);
            steps += 1;
        }
        replay
            .as_mut()
            .unwrap()
            .check(&mut fixtures, tuple(observation), line + 1);
    }
    assert!(resets > 2 && steps > 0, "empty TLC replay");
    println!("Replayed {resets} TLC traces and {steps} authority transitions");
}
