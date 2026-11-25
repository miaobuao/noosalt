use std::collections::{BTreeMap, BTreeSet, VecDeque};

use peer_workflows::{HostLockState, OutboxPhase};
use protocol_types::{
    AccessDomainId, DomainControlId, EndpointId, FactId, InvitationId, OperationId,
    PairingCeremonyId, ResourceRef, SpaceId,
};
use replica_kernel::Subject;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct RuntimeCursor(pub u64);

impl RuntimeCursor {
    pub const START: Self = Self(0);

    pub fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObserveScope {
    All,
    Host,
    Operation(OperationId),
    Domain(AccessDomainId),
    Space(SpaceId),
    Resource(ResourceRef),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ProductEvent {
    HostChanged {
        lock_state: HostLockState,
        subject: Option<Subject>,
    },
    OperationUpdated {
        operation: OperationId,
        domain: Option<AccessDomainId>,
        space: Option<SpaceId>,
        resource: Option<ResourceRef>,
    },
    DomainConverged {
        domain: AccessDomainId,
        deferred_seals: Vec<DomainControlId>,
    },
    SpaceChanged {
        space: SpaceId,
        domain: AccessDomainId,
    },
    ResourceUpdated {
        target: ResourceRef,
        version: Option<FactId>,
    },
    OutboxUpdated {
        operation: OperationId,
        phase: OutboxPhase,
    },
    PairingUpdated {
        ceremony: PairingCeremonyId,
    },
    InvitationUpdated {
        invitation: InvitationId,
        domain: AccessDomainId,
        space: Option<SpaceId>,
    },
    PeerSynced {
        endpoint: EndpointId,
        changed: bool,
    },
    DomainSyncProgress {
        domain: AccessDomainId,
    },
    RealtimeDeltaReceived {
        target: ResourceRef,
        author: Subject,
        update: Vec<u8>,
    },
    RealtimePresenceReceived {
        target: ResourceRef,
        author: Subject,
        cursor: u64,
        selection_end: u64,
        status: String,
    },
    MemberChannelMessageReceived {
        parent_domain: AccessDomainId,
        app_id: String,
        channel: String,
        sender_subject: Subject,
        payload: Vec<u8>,
    },
    LocalRetired {
        subject: Subject,
    },
}

impl ProductEvent {
    pub fn matches(&self, scope: ObserveScope) -> bool {
        match scope {
            ObserveScope::All => true,
            ObserveScope::Host => matches!(
                self,
                Self::HostChanged { .. }
                    | Self::PairingUpdated { .. }
                    | Self::LocalRetired { .. }
                    | Self::OutboxUpdated { .. }
                    | Self::PeerSynced { .. }
            ),
            ObserveScope::Operation(op) => matches!(
                self,
                Self::OperationUpdated { operation, .. } | Self::OutboxUpdated { operation, .. }
                    if *operation == op
            ),
            ObserveScope::Domain(dom) => match self {
                Self::DomainConverged { domain, .. }
                | Self::DomainSyncProgress { domain }
                | Self::SpaceChanged { domain, .. }
                | Self::InvitationUpdated { domain, .. } => *domain == dom,
                Self::ResourceUpdated { target, .. }
                | Self::RealtimeDeltaReceived { target, .. }
                | Self::RealtimePresenceReceived { target, .. } => target.domain == dom,
                Self::MemberChannelMessageReceived { parent_domain, .. } => *parent_domain == dom,
                Self::OperationUpdated {
                    domain, resource, ..
                } => *domain == Some(dom) || resource.is_some_and(|r| r.domain == dom),
                Self::HostChanged { .. }
                | Self::OutboxUpdated { .. }
                | Self::PairingUpdated { .. }
                | Self::PeerSynced { .. }
                | Self::LocalRetired { .. } => false,
            },
            ObserveScope::Space(sp) => match self {
                Self::SpaceChanged { space, .. } => *space == sp,
                Self::InvitationUpdated { space, domain, .. } => {
                    *space == Some(sp) || *domain == sp.default_domain()
                }
                Self::DomainConverged { domain, .. } | Self::DomainSyncProgress { domain } => {
                    *domain == sp.default_domain()
                }
                Self::ResourceUpdated { target, .. }
                | Self::RealtimeDeltaReceived { target, .. }
                | Self::RealtimePresenceReceived { target, .. } => {
                    target.domain == sp.default_domain()
                }
                Self::MemberChannelMessageReceived { parent_domain, .. } => {
                    *parent_domain == sp.default_domain()
                }
                Self::OperationUpdated {
                    space,
                    domain,
                    resource,
                    ..
                } => {
                    *space == Some(sp)
                        || *domain == Some(sp.default_domain())
                        || resource.is_some_and(|r| r.domain == sp.default_domain())
                }
                Self::HostChanged { .. }
                | Self::OutboxUpdated { .. }
                | Self::PairingUpdated { .. }
                | Self::PeerSynced { .. }
                | Self::LocalRetired { .. } => false,
            },
            ObserveScope::Resource(target_ref) => match self {
                Self::ResourceUpdated { target, .. }
                | Self::RealtimeDeltaReceived { target, .. }
                | Self::RealtimePresenceReceived { target, .. } => *target == target_ref,
                Self::OperationUpdated { resource, .. } => *resource == Some(target_ref),
                Self::HostChanged { .. }
                | Self::DomainConverged { .. }
                | Self::DomainSyncProgress { .. }
                | Self::SpaceChanged { .. }
                | Self::OutboxUpdated { .. }
                | Self::PairingUpdated { .. }
                | Self::InvitationUpdated { .. }
                | Self::PeerSynced { .. }
                | Self::MemberChannelMessageReceived { .. }
                | Self::LocalRetired { .. } => false,
            },
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SequencedEvent {
    pub cursor: RuntimeCursor,
    pub event: ProductEvent,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ObservationBatch {
    Events {
        events: Vec<SequencedEvent>,
        next_cursor: RuntimeCursor,
    },
    Lagged {
        skipped_through: RuntimeCursor,
        resumed_at: RuntimeCursor,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EventLog {
    capacity: usize,
    next_seq: u64,
    events: VecDeque<SequencedEvent>,
}

impl EventLog {
    pub fn with_capacity(capacity: usize) -> Self {
        let capacity = capacity.max(1);
        Self {
            capacity,
            next_seq: 1,
            events: VecDeque::with_capacity(capacity),
        }
    }

    pub fn capacity(&self) -> usize {
        self.capacity
    }

    pub fn latest_cursor(&self) -> RuntimeCursor {
        RuntimeCursor(self.next_seq.saturating_sub(1))
    }

    pub fn oldest_retained_cursor(&self) -> u64 {
        self.next_seq - self.events.len() as u64
    }

    pub fn append(&mut self, event: ProductEvent) -> RuntimeCursor {
        if self.events.len() == self.capacity {
            self.events.pop_front();
        }
        let cursor = RuntimeCursor(self.next_seq);
        self.next_seq = self.next_seq.saturating_add(1);
        self.events.push_back(SequencedEvent { cursor, event });
        cursor
    }

    pub fn read_since(&self, scope: ObserveScope, cursor: RuntimeCursor) -> ObservationBatch {
        let latest = self.latest_cursor();
        if cursor.0 > latest.0 {
            return ObservationBatch::Lagged {
                skipped_through: latest,
                resumed_at: latest,
            };
        }
        let oldest = self.oldest_retained_cursor();
        if cursor.0.saturating_add(1) < oldest {
            let resumed = RuntimeCursor(oldest.saturating_sub(1));
            return ObservationBatch::Lagged {
                skipped_through: resumed,
                resumed_at: resumed,
            };
        }
        let events = self
            .events
            .iter()
            .filter(|entry| entry.cursor.0 > cursor.0 && entry.event.matches(scope))
            .cloned()
            .collect();
        ObservationBatch::Events {
            events,
            next_cursor: latest,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncCompletion {
    Completed,
    ReleasedStale,
    Ignored,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncCoordinatorState {
    epoch: u64,
    retired: bool,
    in_flight: BTreeMap<EndpointId, u64>,
    pending: BTreeSet<EndpointId>,
}

impl Default for SyncCoordinatorState {
    fn default() -> Self {
        Self::new()
    }
}

impl SyncCoordinatorState {
    pub fn new() -> Self {
        Self {
            epoch: 1,
            retired: false,
            in_flight: BTreeMap::new(),
            pending: BTreeSet::new(),
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn is_current_epoch(&self, epoch: u64) -> bool {
        !self.retired && self.epoch == epoch
    }

    pub fn is_retired(&self) -> bool {
        self.retired
    }

    pub fn in_flight(&self) -> &BTreeMap<EndpointId, u64> {
        &self.in_flight
    }

    pub fn pending(&self) -> &BTreeSet<EndpointId> {
        &self.pending
    }

    pub fn bump_epoch(&mut self) -> u64 {
        self.epoch = self.epoch.saturating_add(1);
        self.epoch
    }

    pub fn retire(&mut self) {
        self.retired = true;
        self.epoch = self.epoch.saturating_add(1);
        self.in_flight.clear();
        self.pending.clear();
    }

    pub fn request_sync(&mut self, peer: EndpointId) -> bool {
        if self.retired {
            return false;
        }
        self.pending.insert(peer)
    }

    pub fn begin_next_sync(&mut self) -> Option<(u64, EndpointId)> {
        if self.retired {
            return None;
        }
        let next_peer = self
            .pending
            .iter()
            .copied()
            .find(|peer| !self.in_flight.contains_key(peer))?;
        self.pending.remove(&next_peer);
        self.in_flight.insert(next_peer, self.epoch);
        Some((self.epoch, next_peer))
    }

    pub fn complete_sync(&mut self, epoch: u64, peer: EndpointId) -> SyncCompletion {
        if self.retired {
            return SyncCompletion::Ignored;
        }
        match self.in_flight.get(&peer).copied() {
            Some(active_epoch) if active_epoch == epoch => {
                self.in_flight.remove(&peer);
                if epoch == self.epoch {
                    SyncCompletion::Completed
                } else {
                    SyncCompletion::ReleasedStale
                }
            }
            _ => SyncCompletion::Ignored,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(tag: u8) -> EndpointId {
        EndpointId::from_bytes([tag; 32])
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn event_log_detects_lag_and_advances_watermarks_cleanly() {
        let mut log = EventLog::with_capacity(2);
        let d1 = AccessDomainId::from_bytes([1; 32]);
        let d2 = AccessDomainId::from_bytes([2; 32]);

        assert_eq!(
            log.read_since(ObserveScope::All, RuntimeCursor::START),
            ObservationBatch::Events {
                events: Vec::new(),
                next_cursor: RuntimeCursor(0),
            }
        );

        let c1 = log.append(ProductEvent::DomainConverged {
            domain: d1,
            deferred_seals: Vec::new(),
        });
        let c2 = log.append(ProductEvent::DomainConverged {
            domain: d2,
            deferred_seals: Vec::new(),
        });
        assert_eq!((c1.0, c2.0), (1, 2));

        let ObservationBatch::Events {
            events,
            next_cursor,
        } = log.read_since(ObserveScope::Domain(d1), RuntimeCursor::START)
        else {
            panic!("expected non-lagged batch");
        };
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].cursor, RuntimeCursor(1));
        assert_eq!(next_cursor, RuntimeCursor(2));

        // Append c3 -> evicts c1; slow reader still at START sees Lagged(1 -> 1).
        log.append(ProductEvent::DomainConverged {
            domain: d2,
            deferred_seals: Vec::new(),
        });
        let lag = log.read_since(ObserveScope::All, RuntimeCursor::START);
        assert_eq!(
            lag,
            ObservationBatch::Lagged {
                skipped_through: RuntimeCursor(1),
                resumed_at: RuntimeCursor(1),
            }
        );
        let ObservationBatch::Events {
            events: resumed,
            next_cursor,
        } = log.read_since(ObserveScope::All, RuntimeCursor(1))
        else {
            panic!("expected resumed events");
        };
        assert_eq!(resumed.len(), 2);
        assert_eq!(resumed[0].cursor, RuntimeCursor(2));
        assert_eq!(resumed[1].cursor, RuntimeCursor(3));
        assert_eq!(next_cursor, RuntimeCursor(3));
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn sync_coordinator_enforces_epoch_isolation_and_single_flight() {
        let mut sync = SyncCoordinatorState::new();
        assert!(sync.request_sync(peer(1)));
        assert!(sync.request_sync(peer(2)));
        let (ep1, p1) = sync.begin_next_sync().unwrap();
        assert_eq!((ep1, p1), (1, peer(1)));
        // Dirty request while in-flight is kept in pending until complete.
        assert!(sync.request_sync(peer(1)));
        let (ep2, p2) = sync.begin_next_sync().unwrap();
        assert_eq!((ep2, p2), (1, peer(2)));
        assert_eq!(sync.begin_next_sync(), None);

        // Bump epoch retains in-flight ownership until its original epoch task completes.
        assert_eq!(sync.bump_epoch(), 2);
        assert!(sync.is_current_epoch(2));
        assert!(!sync.is_current_epoch(1));
        assert_eq!(sync.begin_next_sync(), None);
        assert_eq!(sync.complete_sync(2, peer(1)), SyncCompletion::Ignored);
        assert_eq!(
            sync.complete_sync(1, peer(1)),
            SyncCompletion::ReleasedStale
        );
        let (ep_new, p1_again) = sync.begin_next_sync().unwrap();
        assert_eq!((ep_new, p1_again), (2, peer(1)));
        assert_eq!(sync.complete_sync(2, peer(1)), SyncCompletion::Completed);

        sync.retire();
        assert!(!sync.request_sync(peer(3)));
        assert_eq!(sync.begin_next_sync(), None);
        assert_eq!(sync.complete_sync(2, peer(2)), SyncCompletion::Ignored);
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn event_log_clamps_zero_capacity_to_one() {
        let mut log = EventLog::with_capacity(0);
        assert_eq!(log.capacity(), 1);
        let d1 = AccessDomainId::from_bytes([1; 32]);
        let d2 = AccessDomainId::from_bytes([2; 32]);
        log.append(ProductEvent::DomainSyncProgress { domain: d1 });
        log.append(ProductEvent::DomainSyncProgress { domain: d2 });
        let ObservationBatch::Events {
            events,
            next_cursor,
        } = log.read_since(ObserveScope::All, RuntimeCursor(1))
        else {
            panic!("expected single retained event");
        };
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].cursor, RuntimeCursor(2));
        assert_eq!(next_cursor, RuntimeCursor(2));
    }
}
