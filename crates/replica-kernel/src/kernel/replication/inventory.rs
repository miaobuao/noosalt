use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::task::{Context, Poll};

use protocol_types::inventory::{
    InventoryCommitment, InventoryIndex, InventoryPrefix, InventoryProof, InventoryScope,
};
use protocol_types::{FactId, ReplicaInventoryId, ResourceKind, ResourceRef};

use super::sessions::SessionGuard;
use super::{ReplicaInvalidated, ReplicaView};
use crate::files::{ResourceBinding, SignedResourceFact};
use crate::kernel::reading::ReadQualification;
use crate::lifetime::Invalidated;
use crate::replication::AuthenticatedConnection;
use crate::{Kernel, RuleError};

/// A fixed, fully qualified local ID set, not a complete remote inventory.
/// New versions do not enter an existing snapshot. The compact live guard
/// rechecks its original session, scope and resource binding on every page;
/// it does not retain the proof prefix or rescan history between pages.
/// Its derived Merkle tree locates differences in this set only. Neither this
/// runtime state nor any exported commitment is persistent permission.
///
/// ```compile_fail
/// use replica_kernel::ReplicaInventorySnapshot;
/// fn copy(snapshot: &ReplicaInventorySnapshot) -> ReplicaInventorySnapshot {
///     snapshot.clone()
/// }
/// ```
pub struct ReplicaInventorySnapshot {
    session: Weak<SessionGuard>,
    qualification: ReadQualification,
    binding: ResourceBinding,
    metadata: ResourceBinding,
    identity: Arc<()>,
    index: InventoryIndex,
}

impl ReplicaInventorySnapshot {
    pub fn target(&self) -> ResourceRef {
        ResourceRef {
            domain: self.qualification.domain,
            resource: self.qualification.resource,
        }
    }

    pub fn kind(&self) -> ResourceKind {
        self.index.scope().kind
    }

    /// Passive original qualification, including first/competing genesis.
    /// Ordinary new versions do not extend or invalidate this fixed set.
    /// No history, device session, permission or storage result is retained.
    pub fn invalidated(&self) -> ReplicaInvalidated {
        ReplicaInvalidated::new(self.qualification.invalidations(), &self.session)
            .with_binding(self.binding.invalidated())
    }

    /// A local scheduling hint when this resource gains a retained candidate
    /// or the original qualification ends. Subscribe before comparing work.
    /// Ordinary arrivals leave this fixed snapshot valid and unchanged;
    /// reopen through the original qualification to compare a fresh set.
    ///
    /// This can include candidates excluded from disclosed history. Never
    /// forward the wake to a peer as evidence of changed inventory: qualify
    /// and compare first. It proves neither persistence nor availability.
    /// Repeated subscriptions to an old, changed snapshot stay ready.
    pub fn changed(&self) -> ReplicaInventoryChanged {
        ReplicaInventoryChanged {
            invalidated: self.invalidated(),
            metadata: self.metadata.invalidated(),
        }
    }

    /// Position data only. Copying/replaying a cursor cannot extend the
    /// snapshot's qualification or resume it after reconnect/restart.
    pub fn cursor(&self) -> ReplicaInventoryCursor {
        ReplicaInventoryCursor {
            snapshot: self.identity.clone(),
            position: 0,
        }
    }
}

/// One disposable local wake, not a wire watch or an inventory result.
/// It retains no snapshot, history, kernel, device session or permission.
/// Dropping it unregisters only this wait and cannot cancel other work.
#[must_use = "await or drop this disposable inventory change notification"]
pub struct ReplicaInventoryChanged {
    invalidated: ReplicaInvalidated,
    metadata: Invalidated,
}

impl Future for ReplicaInventoryChanged {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if Pin::new(&mut this.invalidated).poll(cx).is_ready() {
            Poll::Ready(())
        } else {
            Pin::new(&mut this.metadata).poll(cx)
        }
    }
}

/// An opaque replayable position in exactly one runtime snapshot. It neither
/// contains metadata nor keeps the issuing device session alive.
///
/// ```compile_fail
/// use replica_kernel::ReplicaInventoryCursor;
/// fn forge() -> ReplicaInventoryCursor {
///     ReplicaInventoryCursor { position: 0, snapshot: todo!() }
/// }
/// ```
#[derive(Clone, Debug)]
pub struct ReplicaInventoryCursor {
    snapshot: Arc<()>,
    position: usize,
}

/// Borrowed ID data plus a next position, not an acceptance/availability
/// credential. Complete means the end of this fixed local snapshot only.
#[derive(Debug)]
#[must_use]
pub struct ReplicaInventoryPage<'a> {
    pub facts: &'a [FactId],
    pub next: ReplicaInventoryCursor,
    pub complete: bool,
}

impl Kernel {
    /// Recheck the original snapshot's live qualifications without building
    /// a commitment, generating a proof or enumerating facts. In particular,
    /// a transport must recheck after a suspended write becomes writable.
    pub fn check_replica_inventory_snapshot(
        &self,
        snapshot: &ReplicaInventorySnapshot,
        connection: &AuthenticatedConnection,
    ) -> Result<(), RuleError> {
        self.check_inventory_snapshot(snapshot, connection)
    }

    /// Validate and sort the same complete disclosed history as an ordinary
    /// inventory once. No additional authority or candidate index is built.
    pub fn open_replica_inventory_snapshot(
        &self,
        view: &ReplicaView,
        connection: &AuthenticatedConnection,
        kind: ResourceKind,
    ) -> Result<ReplicaInventorySnapshot, RuleError> {
        let (peer, facts) = self.qualified_replica_inventory(view, connection, kind)?;
        let target = view.target();
        let session = view.session.upgrade().ok_or(RuleError::StaleGeneration)?;
        let scope = InventoryScope {
            profile: session.profile(),
            target,
            kind,
            control: self.authority(target.domain)?.qualified_head()?.control(),
        };
        Ok(ReplicaInventorySnapshot {
            session: view.session.clone(),
            qualification: self.qualify_subject_read(peer, target.domain, target.resource)?,
            binding: self.files.observe_binding(target),
            metadata: self.files.observe_metadata(target),
            identity: Arc::new(()),
            index: InventoryIndex::new(scope, facts),
        })
    }

    /// Deterministic only within the same target, kind, unique control head
    /// and session profile. This is a local fixed-set claim, not a receipt or
    /// a capability. Building the shared lazy tree never requalifies history.
    pub fn replica_inventory_commitment(
        &self,
        snapshot: &ReplicaInventorySnapshot,
        connection: &AuthenticatedConnection,
    ) -> Result<InventoryCommitment, RuleError> {
        self.check_inventory_snapshot(snapshot, connection)?;
        let commitment = snapshot.index.commitment();
        self.check_inventory_snapshot(snapshot, connection)?;
        Ok(commitment)
    }

    /// One authenticated compressed subtree of the same fixed snapshot. Even
    /// absence/root probes require its live device session and read scope.
    /// The proof locates IDs only; fetching still uses the ordinary intake.
    pub fn replica_inventory_probe(
        &self,
        snapshot: &ReplicaInventorySnapshot,
        connection: &AuthenticatedConnection,
        prefix: InventoryPrefix,
    ) -> Result<InventoryProof, RuleError> {
        self.check_inventory_snapshot(snapshot, connection)?;
        let proof = snapshot.index.probe(prefix);
        self.check_inventory_snapshot(snapshot, connection)?;
        Ok(proof)
    }

    /// Qualified local pruning without generating or verifying our own proof.
    pub fn replica_inventory_subtree_root(
        &self,
        snapshot: &ReplicaInventorySnapshot,
        connection: &AuthenticatedConnection,
        prefix: InventoryPrefix,
    ) -> Result<ReplicaInventoryId, RuleError> {
        self.check_inventory_snapshot(snapshot, connection)?;
        let root = snapshot.index.subtree_root(prefix);
        self.check_inventory_snapshot(snapshot, connection)?;
        Ok(root)
    }

    /// Exact membership in this fixed disclosed set, not candidate validity,
    /// durable availability or current metadata eligibility outside the set.
    pub fn replica_inventory_contains(
        &self,
        snapshot: &ReplicaInventorySnapshot,
        connection: &AuthenticatedConnection,
        id: FactId,
    ) -> Result<bool, RuleError> {
        self.check_inventory_snapshot(snapshot, connection)?;
        Ok(snapshot.index.facts().as_slice().binary_search(&id).is_ok())
    }

    /// Exact originals from the already-qualified fixed set. Qualification at
    /// opening checked causal eligibility and every source disclosure; the
    /// snapshot's live generations and genesis binding guard that result.
    /// Do not repeat an ancestry traversal for each member of the inventory.
    pub fn replica_inventory_fact(
        &self,
        snapshot: &ReplicaInventorySnapshot,
        connection: &AuthenticatedConnection,
        id: FactId,
    ) -> Result<&SignedResourceFact, RuleError> {
        if !self.replica_inventory_contains(snapshot, connection, id)? {
            return Err(RuleError::NotAuthorized);
        }
        self.files
            .fact(id)
            .map(|fact| fact.original())
            .ok_or(RuleError::NotAuthorized)
    }

    /// Demand is caller-selected backpressure, not a protocol size limit.
    /// IDs are borrowed without copying, sorting or qualifying their ancestry
    /// again. Failures do not consume the cursor; even an empty/final page
    /// requires the original live scope. A cursor from any other snapshot is
    /// rejected, including one with the same target and identical ID bytes.
    pub fn replica_inventory_page<'a>(
        &self,
        snapshot: &'a ReplicaInventorySnapshot,
        connection: &AuthenticatedConnection,
        cursor: &ReplicaInventoryCursor,
        demand: NonZeroUsize,
    ) -> Result<ReplicaInventoryPage<'a>, RuleError> {
        self.check_inventory_snapshot(snapshot, connection)?;
        let facts = snapshot.index.facts().as_slice();
        if !Arc::ptr_eq(&snapshot.identity, &cursor.snapshot) || cursor.position > facts.len() {
            return Err(RuleError::WrongScope);
        }
        let end = cursor
            .position
            .saturating_add(demand.get())
            .min(facts.len());
        Ok(ReplicaInventoryPage {
            facts: &facts[cursor.position..end],
            next: ReplicaInventoryCursor {
                snapshot: snapshot.identity.clone(),
                position: end,
            },
            complete: end == facts.len(),
        })
    }

    fn check_inventory_snapshot(
        &self,
        snapshot: &ReplicaInventorySnapshot,
        connection: &AuthenticatedConnection,
    ) -> Result<(), RuleError> {
        let session = snapshot
            .session
            .upgrade()
            .ok_or(RuleError::StaleGeneration)?;
        self.check_bound_device_session(&session, connection)?;
        self.check_read_qualification(&snapshot.qualification)?;
        let target = snapshot.target();
        let binding = self.files.binding_revision(target.domain, target.resource);
        if !snapshot.binding.matches(binding) {
            return Err(RuleError::StaleGeneration);
        }
        Ok(())
    }
}
