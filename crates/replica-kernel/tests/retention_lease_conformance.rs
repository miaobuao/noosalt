#![allow(
    clippy::print_stdout,
    clippy::cast_sign_loss,
    reason = "conformance test harness prints trace diagnostics and converts non-negative trace indices"
)]
#![cfg(not(target_arch = "wasm32"))]

use protocol_crypto::{EntropySource, EntropyUnavailable};
use protocol_types::cipher::{
    CipherHeaderV1, CipherKind, CipherObjectV1, CipherProfile, ObjectNonce,
};
use protocol_types::codec::WireValue;
use protocol_types::{AccessDomainId, CanonicalSet, ObjectId, RetentionRootId};
use replica_kernel::retention::{
    CollectionPlan, ObjectLease, ObjectState, ProtectionReason, ProtectionRoot, Retention,
    RetentionError,
};

#[path = "../../../verification/trace-replay.rs"]
mod trace_replay;

struct Entropy(u8);

impl EntropySource for Entropy {
    fn fill_256_bits(&mut self, output: &mut [u8; 32]) -> Result<(), EntropyUnavailable> {
        output.fill(self.0);
        Ok(())
    }
}

struct Fixtures {
    objects: [CipherObjectV1; 2],
    ids: [ObjectId; 2],
}

impl Fixtures {
    fn new() -> Self {
        let object = |seed, children: Vec<ObjectId>| CipherObjectV1 {
            header: CipherHeaderV1 {
                kind: if children.is_empty() {
                    CipherKind::DataChunk
                } else {
                    CipherKind::ManifestBranch
                },
                domain_id: AccessDomainId::from_bytes([0x41; 32]),
                cipher_profile: CipherProfile::from_canonical_bytes(&[1]).unwrap(),
                plaintext_length: 0,
                storage_children: CanonicalSet::new(children),
                nonce: ObjectNonce::from_bytes([seed; 24]),
            },
            ciphertext: vec![seed; 16],
        };
        let leaf = object(1, vec![]);
        let parent = object(2, vec![leaf.id()]);
        Self {
            ids: [leaf.id(), parent.id()],
            objects: [leaf, parent],
        }
    }

    fn mask(&self, ids: impl IntoIterator<Item = ObjectId>) -> i64 {
        ids.into_iter()
            .map(|id| {
                1 << self
                    .ids
                    .iter()
                    .position(|candidate| *candidate == id)
                    .expect("foreign model object")
            })
            .sum()
    }

    fn retention(&self, scenario: usize, epoch: u8, deleting: i64) -> Retention {
        let mut retention = Retention::new(&mut Entropy(epoch + 1)).unwrap();
        for object in &self.objects {
            retention.record_object(object).unwrap();
        }
        if scenario == 1 {
            retention
                .protect(ProtectionRoot {
                    id: RetentionRootId::from_bytes([0x90; 32]),
                    reason: ProtectionReason::RetainedHistory,
                    objects: CanonicalSet::new(vec![self.ids[0]]),
                })
                .unwrap();
        }
        if deleting != 0 {
            let ids = CanonicalSet::new(
                self.ids
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| deleting & (1 << index) != 0)
                    .map(|(_, id)| *id)
                    .collect(),
            );
            let plan = retention.evaluate(&ids).unwrap();
            assert_eq!(self.mask(plan.objects()), deleting);
            retention.begin_collection(plan).unwrap();
        }
        retention
    }
}

struct Replay {
    retention: Retention,
    owned: [Option<ObjectLease>; 3],
    plan: Option<(CollectionPlan, u8)>,
    scenario: usize,
    epoch: u8,
    used: bool,
    result: i64,
    value: i64,
}

impl Replay {
    fn new(fixtures: &Fixtures, scenario: usize) -> Self {
        let mut retention = fixtures.retention(scenario, 0, 0);
        let owned = [
            Some(retention.acquire(fixtures.ids[1]).unwrap()),
            Some(retention.acquire(fixtures.ids[1]).unwrap()),
            None,
        ];
        Self {
            retention,
            owned,
            plan: None,
            scenario,
            epoch: 0,
            used: false,
            result: -1,
            value: -1,
        }
    }

    fn deleting(&self, fixtures: &Fixtures) -> i64 {
        fixtures.mask(
            fixtures
                .ids
                .iter()
                .copied()
                .filter(|id| self.retention.object_state(*id) == ObjectState::Deleting),
        )
    }

    fn observation(&self, fixtures: &Fixtures) -> [i64; 10] {
        let owned = self
            .owned
            .iter()
            .enumerate()
            .filter(|(_, lease)| lease.is_some())
            .map(|(slot, _)| 1 << slot)
            .sum();
        let current = self
            .owned
            .iter()
            .enumerate()
            .filter(|(_, lease)| {
                lease
                    .as_ref()
                    .is_some_and(|lease| self.retention.check_lease(lease).is_ok())
            })
            .map(|(slot, _)| 1 << slot)
            .sum();
        let plan = self
            .retention
            .evaluate(&CanonicalSet::new(fixtures.ids.to_vec()))
            .unwrap();
        [
            owned,
            current,
            fixtures.mask(plan.objects()),
            i64::from(self.epoch),
            i64::from(self.used),
            self.deleting(fixtures),
            self.result,
            self.value,
            self.plan
                .as_ref()
                .map_or(0, |(plan, _)| fixtures.mask(plan.objects())),
            self.plan
                .as_ref()
                .map_or(-1, |(_, epoch)| i64::from(*epoch)),
        ]
    }

    fn apply(&mut self, fixtures: &Fixtures, [action, slot, kind, extra]: [i64; 4]) {
        assert_eq!((kind, extra), (0, 0));
        let slot = usize::try_from(slot).unwrap();
        assert!(slot < if [2, 3, 8].contains(&action) { 3 } else { 1 });
        self.value = i64::try_from(slot).unwrap();
        match action {
            1 => {
                assert!(!self.used && self.owned[2].is_none());
                self.value = 2;
                match self.retention.acquire(fixtures.ids[1]) {
                    Ok(lease) => {
                        self.owned[2] = Some(lease);
                        self.used = true;
                        self.result = 1;
                    }
                    Err(RetentionError::ObjectDeleting(_)) => self.result = 0,
                    Err(error) => panic!("unexpected acquire failure: {error:?}"),
                }
            }
            2 => {
                drop(self.owned[slot].take().unwrap());
                self.result = 1;
            }
            3 => match self.retention.release(self.owned[slot].take().unwrap()) {
                Ok(()) => self.result = 1,
                Err(RetentionError::StaleLease) => self.result = 0,
                Err(error) => panic!("unexpected release failure: {error:?}"),
            },
            4 => {
                self.value = i64::try_from(self.retention.reap_dropped_leases().unwrap()).unwrap();
                self.result = 1;
            }
            5 => {
                let plan = self
                    .retention
                    .evaluate(&CanonicalSet::new(fixtures.ids.to_vec()))
                    .unwrap();
                self.value = fixtures.mask(plan.objects());
                self.plan = Some((plan, self.epoch));
                self.result = 1;
            }
            6 => {
                let (plan, _) = self.plan.take().unwrap();
                match self.retention.begin_collection(plan) {
                    Ok(tickets) => {
                        self.value = fixtures.mask(tickets.iter().map(|ticket| ticket.object()));
                        self.result = 1;
                    }
                    Err(RetentionError::StalePlan) => {
                        self.value = -1;
                        self.result = 0;
                    }
                    Err(error) => panic!("unexpected mark failure: {error:?}"),
                }
            }
            7 => {
                assert_eq!(self.epoch, 0);
                self.epoch = 1;
                self.retention =
                    fixtures.retention(self.scenario, self.epoch, self.deleting(fixtures));
                self.result = 1;
                self.value = -1;
            }
            8 => {
                self.result = i64::from(
                    self.retention
                        .check_lease(self.owned[slot].as_ref().unwrap())
                        .is_ok(),
                )
            }
            _ => panic!("unknown retention-lease action"),
        }
    }
}

#[test]
#[ignore = "requires TLC lease graph; run node verification/retention-lease/check.mjs through mise"]
fn replays_tlc_retention_lease_graph() {
    let path = std::env::var_os("NOOSALT_RETENTION_LEASE_TRACES").expect("missing lease graph");
    let counts = trace_replay::replay::<_, 11>(path, Fixtures::new, |fixtures, trace| {
        let scenario = usize::try_from(trace[0].event[1]).unwrap();
        assert!(scenario < 2);
        let mut replay = Replay::new(fixtures, scenario);
        for (index, step) in trace.iter().enumerate() {
            if index == 0 {
                assert_eq!(step.event, [0, i64::try_from(scenario).unwrap(), 0, 0]);
            } else {
                replay.apply(fixtures, step.event);
            }
            assert_eq!(
                replay.observation(fixtures).as_slice(),
                &step.observation[..10],
                "lease mismatch at line {}",
                step.line
            );
        }
        // Probe hidden deferred cleanup only after this independent trace has
        // ended. This observes the real queue without a shadow lease ledger or
        // changing any prefix before its next model action.
        let expected = trace.last().unwrap().observation[10];
        assert_eq!(
            i64::try_from(replay.retention.reap_dropped_leases().unwrap()).unwrap(),
            expected,
            "cleanup probe mismatch at trace line {}",
            trace.last().unwrap().line
        );
    });
    assert!(counts.traces > 1 && counts.transitions > 0);
    println!(
        "Replayed {} TLC traces and {} retention-lease transitions",
        counts.traces, counts.transitions
    );
    println!(
        "Checked {} additional destructive end-of-trace cleanup probes",
        counts.traces
    );
}
