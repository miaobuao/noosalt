use std::num::NonZeroUsize;
use std::sync::{Arc, Weak};

use resource_types::{CanonicalSet, FactId, ResourceKind, ResourceRef};

use super::ReplicaView;
use super::sessions::SessionGuard;
use crate::kernel::reading::ReadQualification;
use crate::replication::AuthenticatedConnection;
use crate::{Kernel, RuleError};

/// A fixed, fully qualified local ID set, not a complete remote inventory.
/// New versions do not enter an existing snapshot. The compact live guard
/// rechecks its original session, scope and resource binding on every page;
/// it does not retain the proof prefix or rescan history between pages.
/// This is runtime state, not a Merkle commitment or persistent permission.
///
/// ```compile_fail
/// use resource_core::ReplicaInventorySnapshot;
/// fn copy(snapshot: &ReplicaInventorySnapshot) -> ReplicaInventorySnapshot {
///     snapshot.clone()
/// }
/// ```
pub struct ReplicaInventorySnapshot {
    session: Weak<SessionGuard>,
    qualification: ReadQualification,
    binding: Option<Arc<()>>,
    identity: Arc<()>,
    kind: ResourceKind,
    facts: CanonicalSet<FactId>,
}

impl ReplicaInventorySnapshot {
    pub fn target(&self) -> ResourceRef {
        ResourceRef {
            domain: self.qualification.domain,
            resource: self.qualification.resource,
        }
    }

    pub fn kind(&self) -> ResourceKind {
        self.kind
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

/// An opaque replayable position in exactly one runtime snapshot. It neither
/// contains metadata nor keeps the issuing device session alive.
///
/// ```compile_fail
/// use resource_core::ReplicaInventoryCursor;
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
        Ok(ReplicaInventorySnapshot {
            session: view.session.clone(),
            qualification: self.qualify_subject_read(peer, target.domain, target.resource)?,
            binding: self
                .files
                .binding_revision(target.domain, target.resource)
                .cloned(),
            identity: Arc::new(()),
            kind,
            facts,
        })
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
        let session = snapshot
            .session
            .upgrade()
            .ok_or(RuleError::StaleGeneration)?;
        self.check_bound_device_session(&session, connection)?;
        self.check_read_qualification(&snapshot.qualification)?;
        let target = snapshot.target();
        let binding = self.files.binding_revision(target.domain, target.resource);
        let unchanged = match (&snapshot.binding, binding) {
            (Some(before), Some(now)) => Arc::ptr_eq(before, now),
            (None, None) => true,
            _ => false,
        };
        if !unchanged {
            return Err(RuleError::StaleGeneration);
        }
        let facts = snapshot.facts.as_slice();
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
}
