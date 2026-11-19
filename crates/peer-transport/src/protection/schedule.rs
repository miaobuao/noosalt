use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use peer_workflows::{CustodyTaskKey, PendingCustodyTask, ResourceSession};
use protocol_crypto::DomainIndexKey;
use protocol_types::RecoveryTargetId;
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, Kernel};

use crate::streams::ConnectionOwner;
use crate::{DeviceConnection, TransportError};

use super::{ProtectionAttempt, ProtectionAttempts};

/// Registry of active authenticated `DeviceConnection`s mapped by the exact
/// approved `RecoveryTargetId` destination they represent.
#[derive(Clone, Default)]
pub struct ProtectionTargets {
    connections: BTreeMap<RecoveryTargetId, Arc<DeviceConnection>>,
}

impl ProtectionTargets {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.connections.len()
    }

    pub fn is_empty(&self) -> bool {
        self.connections.is_empty()
    }

    pub fn get(&self, destination: RecoveryTargetId) -> Option<Arc<DeviceConnection>> {
        self.connections.get(&destination).cloned()
    }

    pub fn insert(
        &mut self,
        kernel: &Kernel,
        destination: RecoveryTargetId,
        connection: Arc<DeviceConnection>,
    ) -> Result<bool, TransportError> {
        kernel.check_device_session(connection.session(), connection.observation())?;
        if self
            .connections
            .get(&destination)
            .is_some_and(|existing| Arc::ptr_eq(existing, &connection))
        {
            return Ok(false);
        }
        self.connections.insert(destination, connection);
        Ok(true)
    }

    pub fn remove_target(
        &mut self,
        destination: RecoveryTargetId,
    ) -> Option<Arc<DeviceConnection>> {
        self.connections.remove(&destination)
    }

    pub fn remove_connection(
        &mut self,
        connection: &Arc<DeviceConnection>,
    ) -> Vec<RecoveryTargetId> {
        let removed: Vec<RecoveryTargetId> = self
            .connections
            .iter()
            .filter_map(|(destination, candidate)| {
                Arc::ptr_eq(candidate, connection).then_some(*destination)
            })
            .collect();
        for destination in &removed {
            self.connections.remove(destination);
        }
        removed
    }
}

/// One destination-bound scheduling turn for autonomous custody upload,
/// verification, or repair.
pub struct ProtectionTurn {
    pub task: PendingCustodyTask,
    pub recheck: bool,
    pub connection: Arc<DeviceConnection>,
}

impl ProtectionTurn {
    pub fn begin<'c, 'k, R: Repository>(
        self,
        session: &ResourceSession<R>,
        caller: &'c Caller,
        index: &'k DomainIndexKey,
        maximum_response_bytes: usize,
    ) -> Result<ProtectionAttempt<'c, 'k>, TransportError> {
        ProtectionAttempt::begin(
            ConnectionOwner::Shared(self.connection),
            session,
            caller,
            self.task.key,
            self.recheck,
            index,
            maximum_response_bytes,
        )
    }
}

#[derive(Clone, Copy)]
struct QueuedTask {
    key: CustodyTaskKey,
    recheck: bool,
}

/// Finite, deterministic selector pairing `ResourceSession` custody work with
/// connected `ProtectionTargets`. Never polls in a loop or touches network IO.
pub struct ProtectionSchedule<'c> {
    caller: &'c Caller,
    targets: ProtectionTargets,
    explicit_rechecks: BTreeSet<CustodyTaskKey>,
    queue: VecDeque<QueuedTask>,
}

#[must_use = "drive the finite scan or drop it to resume scheduling"]
pub struct ProtectionScan<'s, 'c> {
    schedule: &'s mut ProtectionSchedule<'c>,
    cursor: ScanCursor,
}

pub(super) struct ScanCursor {
    needs_snapshot: bool,
}

impl<'c> ProtectionSchedule<'c> {
    pub fn new(caller: &'c Caller, targets: ProtectionTargets) -> Self {
        Self {
            caller,
            targets,
            explicit_rechecks: BTreeSet::new(),
            queue: VecDeque::new(),
        }
    }

    pub fn insert_target(
        &mut self,
        kernel: &Kernel,
        destination: RecoveryTargetId,
        connection: Arc<DeviceConnection>,
    ) -> Result<bool, TransportError> {
        self.targets.insert(kernel, destination, connection)
    }

    pub fn remove_target(
        &mut self,
        destination: RecoveryTargetId,
    ) -> Option<Arc<DeviceConnection>> {
        let removed = self.targets.remove_target(destination);
        if removed.is_some() {
            self.queue
                .retain(|entry| entry.key.destination != destination);
        }
        removed
    }

    pub fn remove_connection(
        &mut self,
        connection: &Arc<DeviceConnection>,
    ) -> Vec<RecoveryTargetId> {
        let removed = self.targets.remove_connection(connection);
        if !removed.is_empty() {
            self.queue
                .retain(|entry| !removed.contains(&entry.key.destination));
        }
        removed
    }

    pub fn request_recheck(&mut self, key: CustodyTaskKey) -> bool {
        self.explicit_rechecks.insert(key)
    }

    pub fn request_target_rechecks<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
        destination: RecoveryTargetId,
    ) -> Result<usize, TransportError> {
        let keys = session.custody_target_recheck_keys(self.caller, destination)?;
        let count = keys.len();
        self.explicit_rechecks.extend(keys);
        Ok(count)
    }

    pub fn scan(&mut self) -> ProtectionScan<'_, 'c> {
        ProtectionScan {
            cursor: self.restart_scan(),
            schedule: self,
        }
    }

    pub(super) fn restart_scan(&mut self) -> ScanCursor {
        ScanCursor {
            needs_snapshot: true,
        }
    }

    pub fn into_targets(self) -> ProtectionTargets {
        self.targets
    }

    fn refresh_queue<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
    ) -> Result<(), TransportError> {
        self.queue.clear();
        let pending = session.pending_custody_tasks(self.caller)?;
        let mut seen = BTreeSet::new();
        for task in pending {
            seen.insert(task.key);
            self.explicit_rechecks.remove(&task.key);
            self.queue.push_back(QueuedTask {
                key: task.key,
                recheck: false,
            });
        }
        let mut remaining_rechecks = BTreeSet::new();
        for key in std::mem::take(&mut self.explicit_rechecks) {
            if seen.contains(&key) {
                continue;
            }
            if session.custody_recheck_task(self.caller, key)?.is_none() {
                continue;
            }
            if self.targets.get(key.destination).is_some() {
                self.queue.push_back(QueuedTask { key, recheck: true });
            } else {
                remaining_rechecks.insert(key);
            }
        }
        self.explicit_rechecks = remaining_rechecks;
        Ok(())
    }
}

impl ProtectionScan<'_, '_> {
    pub fn next<R: Repository>(
        &mut self,
        session: &ResourceSession<R>,
        attempts: &ProtectionAttempts<'_>,
    ) -> Result<Option<ProtectionTurn>, TransportError> {
        self.cursor.next(self.schedule, session, attempts)
    }
}

impl ScanCursor {
    pub(super) fn new() -> Self {
        Self {
            needs_snapshot: true,
        }
    }

    pub(super) fn next<R: Repository>(
        &mut self,
        schedule: &mut ProtectionSchedule<'_>,
        session: &ResourceSession<R>,
        attempts: &ProtectionAttempts<'_>,
    ) -> Result<Option<ProtectionTurn>, TransportError> {
        if self.needs_snapshot {
            schedule.refresh_queue(session)?;
            self.needs_snapshot = false;
        }
        while let Some(entry) = schedule.queue.pop_front() {
            if attempts.contains(entry.key) {
                continue;
            }
            let Some(connection) = schedule.targets.get(entry.key.destination) else {
                continue;
            };
            if let Err(error) = session
                .kernel()?
                .check_device_session(connection.session(), connection.observation())
            {
                schedule.targets.remove_connection(&connection);
                return Err(error.into());
            }
            let task = if entry.recheck {
                session.custody_recheck_task(schedule.caller, entry.key)?
            } else {
                session.custody_task_for(schedule.caller, entry.key)?
            };
            let Some(task) = task else {
                continue;
            };
            return Ok(Some(ProtectionTurn {
                task,
                recheck: entry.recheck,
                connection,
            }));
        }
        Ok(None)
    }
}
