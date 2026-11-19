use protocol_types::codec::DecodeError;
use protocol_types::inventory::{
    InventoryCommitment, InventoryNode, InventoryPrefix, InventoryProof,
};
use protocol_types::{CanonicalSet, FactId, ReplicaInventoryId, ResourceRef};
use replica_kernel::replication::AuthenticatedConnection;
use replica_kernel::repository::Repository;
use replica_kernel::{
    ReplicaInvalidated, ReplicaInventoryChanged, ReplicaInventorySnapshot, RuleError,
};

use crate::{IntentError, ResourceSession};

#[derive(Clone, Copy)]
struct Probe {
    prefix: InventoryPrefix,
    root: ReplicaInventoryId,
}

/// One disposable difference traversal against a pinned remote claim and a
/// qualified local snapshot. Only one probe is in flight. No original, live
/// permission or durable progress is reconstructed from remote proofs.
///
/// ```compile_fail
/// use peer_workflows::ReplicaInventoryRound;
/// fn copy(round: &ReplicaInventoryRound) -> ReplicaInventoryRound {
///     round.clone()
/// }
/// ```
pub struct ReplicaInventoryRound {
    snapshot: ReplicaInventorySnapshot,
    remote: InventoryCommitment,
    pending: Vec<Probe>,
    requested: Option<Probe>,
    last: Option<Probe>,
    missing: Vec<FactId>,
    result: Option<CanonicalSet<FactId>>,
}

impl ReplicaInventoryRound {
    pub fn target(&self) -> ResourceRef {
        self.snapshot.target()
    }

    /// Original fixed snapshot invalidation, not a comparison/progress or
    /// storage-readiness notification. Dropping this wait cancels no work.
    pub fn invalidated(&self) -> ReplicaInvalidated {
        self.snapshot.invalidated()
    }

    /// Local hint that the pinned inventory may need a fresh comparison.
    /// It neither changes this round nor reports newly disclosed facts.
    pub fn changed(&self) -> ReplicaInventoryChanged {
        self.snapshot.changed()
    }
}

/// Complete means only that the pinned claims have been compared. Obtain the
/// resulting ID hints through the qualified result accessor, then feed them
/// into the ordinary metadata fetch/validation path with a fresh intake.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ReplicaInventoryStep {
    Probe(InventoryPrefix),
    Complete,
}

/// Traversal outcomes only, never original acceptance or durable receipts.
/// The latest expanded response can be retried while another probe is in
/// flight or after completion; older/unrequested responses fail atomically.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum ReplicaInventoryInput {
    Expanded,
    Duplicate,
}

impl<R: Repository> ResourceSession<R> {
    /// Recheck the original local snapshot without hashing, proofs, metadata
    /// enumeration, IO or permission reconstructed from the peer's claim.
    pub fn check_replica_inventory_round(
        &self,
        round: &ReplicaInventoryRound,
        connection: &AuthenticatedConnection,
    ) -> Result<(), IntentError> {
        self.kernel()?
            .check_replica_inventory_snapshot(&round.snapshot, connection)
            .map_err(Into::into)
    }

    /// Consume one live local snapshot. Peer claims must have exactly its
    /// profile, target, kind and unique control head before roots are compared.
    /// This performs no repository IO, consumes no entropy and grants no intake.
    pub fn begin_replica_inventory(
        &self,
        snapshot: ReplicaInventorySnapshot,
        connection: &AuthenticatedConnection,
        remote: InventoryCommitment,
    ) -> Result<ReplicaInventoryRound, IntentError> {
        let local = self
            .kernel()?
            .replica_inventory_commitment(&snapshot, connection)?;
        if local.scope != remote.scope {
            return Err(RuleError::WrongScope.into());
        }
        let equal = local.root == remote.root;
        Ok(ReplicaInventoryRound {
            snapshot,
            remote,
            pending: if equal {
                Vec::new()
            } else {
                vec![Probe {
                    prefix: InventoryPrefix::root(),
                    root: remote.root,
                }]
            },
            requested: None,
            last: None,
            missing: Vec::new(),
            result: equal.then(|| CanonicalSet::new(vec![])),
        })
    }

    /// Prune equal local subtrees without generating our own proofs. Calls
    /// awaiting a response repeat the same prefix. Prefixes strictly deepen on
    /// expansion, bounding the DFS stack by ID width, never inventory size.
    /// Empty and completed rounds still require the original live snapshot.
    pub fn advance_replica_inventory(
        &self,
        round: &mut ReplicaInventoryRound,
        connection: &AuthenticatedConnection,
    ) -> Result<ReplicaInventoryStep, IntentError> {
        self.check_replica_inventory_round(round, connection)?;
        if round.result.is_some() {
            return Ok(ReplicaInventoryStep::Complete);
        }
        if let Some(probe) = round.requested {
            return Ok(ReplicaInventoryStep::Probe(probe.prefix));
        }
        let mut remaining = round.pending.len();
        while remaining > 0 {
            let probe = round.pending[remaining - 1];
            let local = self.kernel()?.replica_inventory_subtree_root(
                &round.snapshot,
                connection,
                probe.prefix,
            )?;
            remaining -= 1;
            if local != probe.root {
                round.pending.truncate(remaining);
                round.requested = Some(probe);
                return Ok(ReplicaInventoryStep::Probe(probe.prefix));
            }
        }
        round.pending.clear();
        round.result = Some(CanonicalSet::new(std::mem::take(&mut round.missing)));
        Ok(ReplicaInventoryStep::Complete)
    }

    /// Verify against the original pinned root and exact requested prefix
    /// before changing work. Bad proofs and stale scope consume no progress.
    /// Keep only the latest response position for single-flight retry, not an
    /// ever-growing response ledger. Hints remain in memory until completion.
    pub fn supply_replica_inventory(
        &self,
        round: &mut ReplicaInventoryRound,
        connection: &AuthenticatedConnection,
        expected: InventoryPrefix,
        proof: &InventoryProof,
    ) -> Result<ReplicaInventoryInput, IntentError> {
        self.check_replica_inventory_round(round, connection)?;
        let (probe, duplicate) =
            if let Some(probe) = round.requested.filter(|probe| probe.prefix == expected) {
                (probe, false)
            } else if let Some(probe) = round.last.filter(|probe| probe.prefix == expected) {
                (probe, true)
            } else {
                return Err(RuleError::WrongScope.into());
            };
        if proof.verify(&round.remote, expected)? != probe.root {
            return Err(DecodeError::InvalidValue.into());
        }
        // Proof verification may take CPU time while the transport owner closes
        // its connection. Recheck before publishing hints or mutating work.
        self.check_replica_inventory_round(round, connection)?;
        if duplicate {
            return Ok(ReplicaInventoryInput::Duplicate);
        }
        let missing = match proof.node {
            InventoryNode::Leaf(id) => {
                !self
                    .kernel()?
                    .replica_inventory_contains(&round.snapshot, connection, id)?
            }
            _ => false,
        };
        match proof.node {
            InventoryNode::Empty => {}
            InventoryNode::Leaf(id) if missing => round.missing.push(id),
            InventoryNode::Leaf(_) => {}
            InventoryNode::Branch { split, left, right } => {
                let [left_prefix, right_prefix] =
                    split.children().ok_or(DecodeError::InvalidValue)?;
                round.pending.extend([
                    Probe {
                        prefix: right_prefix,
                        root: right,
                    },
                    Probe {
                        prefix: left_prefix,
                        root: left,
                    },
                ]);
            }
        }
        round.last = round.requested.take();
        Ok(ReplicaInventoryInput::Expanded)
    }

    /// Borrow the final remote-only ID hints, not an original/availability
    /// receipt. Concurrent ordinary arrivals do not change the pinned set;
    /// the metadata receiver will independently filter already retained facts.
    pub fn replica_inventory_difference<'a>(
        &self,
        round: &'a ReplicaInventoryRound,
        connection: &AuthenticatedConnection,
    ) -> Result<Option<&'a CanonicalSet<FactId>>, IntentError> {
        self.check_replica_inventory_round(round, connection)?;
        Ok(round.result.as_ref())
    }
}
