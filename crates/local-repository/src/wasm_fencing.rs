//! Pure target-independent Web Storage lock-and-epoch fencing rules shared
//! between wasm IndexedDB/Web-Locks state and native trace conformance checks.

use std::collections::BTreeSet;

use replica_kernel::repository::RepositoryError;

/// Fail closed when prior IndexedDB write durability is uncertain until the
/// browser tab reloads durable state.
pub fn check_usable(recovery_required: bool) -> Result<(), RepositoryError> {
    if recovery_required {
        return Err(RepositoryError::OutcomeUnknown);
    }
    Ok(())
}

/// Transition a namespace recovery gate into `OutcomeUnknown` blocking mode and
/// advance `failure_generation` so older in-flight waiters wake and abort.
pub fn mark_recovery_required(recovery_required: &mut bool, failure_generation: &mut u64) {
    *recovery_required = true;
    *failure_generation = failure_generation.wrapping_add(1);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum TabPhase {
    Idle = 0,
    Writing = 1,
    Blocked = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i64)]
pub enum FencingOutcome {
    Ok = 1,
    LockBusy = 2,
    BlockedRecoveryRequired = 3,
    NoLock = 4,
    StaleEpoch = 5,
    OutcomeUnknown = 6,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TabFencingState {
    pub epoch: u64,
    pub phase: TabPhase,
    pub view_rev: u64,
    pub pending_rev: u64,
}

impl Default for TabFencingState {
    fn default() -> Self {
        Self {
            epoch: 0,
            phase: TabPhase::Idle,
            view_rev: 0,
            pending_rev: 0,
        }
    }
}

/// Multi-tab exclusive-writer coordinator matching the formal `WebStorage` TLA+ model.
#[derive(Clone, Debug)]
pub struct NamespaceFencingCoordinator<const N: usize> {
    holders: BTreeSet<usize>,
    writer_epoch: u64,
    persisted_rev: u64,
    persisted_epoch: u64,
    commit_count: u64,
    tabs: [TabFencingState; N],
    last_result: i64,
}

impl<const N: usize> Default for NamespaceFencingCoordinator<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> NamespaceFencingCoordinator<N> {
    pub fn new() -> Self {
        Self {
            holders: BTreeSet::new(),
            writer_epoch: 0,
            persisted_rev: 0,
            persisted_epoch: 0,
            commit_count: 0,
            tabs: [TabFencingState::default(); N],
            last_result: -1,
        }
    }

    pub fn holders(&self) -> &BTreeSet<usize> {
        &self.holders
    }

    pub fn writer_epoch(&self) -> u64 {
        self.writer_epoch
    }

    pub fn persisted_rev(&self) -> u64 {
        self.persisted_rev
    }

    pub fn persisted_epoch(&self) -> u64 {
        self.persisted_epoch
    }

    pub fn commit_count(&self) -> u64 {
        self.commit_count
    }

    pub fn tab(&self, tab: usize) -> TabFencingState {
        self.tabs[tab]
    }

    pub fn last_result(&self) -> i64 {
        self.last_result
    }

    pub fn acquire_lock(&mut self, tab: usize) -> Result<u64, RepositoryError> {
        if tab >= N || self.tabs[tab].phase != TabPhase::Idle || self.holders.contains(&tab) {
            return Err(RepositoryError::Busy);
        }
        if !self.holders.is_empty() {
            self.last_result = FencingOutcome::LockBusy as i64;
            return Err(RepositoryError::Busy);
        }
        self.holders.insert(tab);
        self.writer_epoch += 1;
        self.tabs[tab].epoch = self.writer_epoch;
        self.tabs[tab].view_rev = self.persisted_rev;
        self.last_result = FencingOutcome::Ok as i64;
        Ok(self.writer_epoch)
    }

    pub fn begin_write(&mut self, tab: usize) -> Result<u64, RepositoryError> {
        if tab >= N || self.tabs[tab].phase == TabPhase::Writing {
            return Err(RepositoryError::Busy);
        }
        if check_usable(self.tabs[tab].phase == TabPhase::Blocked).is_err() {
            self.last_result = FencingOutcome::BlockedRecoveryRequired as i64;
            return Err(RepositoryError::OutcomeUnknown);
        }
        if !self.holders.contains(&tab) {
            self.last_result = FencingOutcome::NoLock as i64;
            return Err(RepositoryError::Unavailable);
        }
        let tab_epoch = self.tabs[tab].epoch;
        if tab_epoch < self.writer_epoch || tab_epoch < self.persisted_epoch || tab_epoch == 0 {
            self.last_result = FencingOutcome::StaleEpoch as i64;
            return Err(RepositoryError::Conflict);
        }
        let next_rev = self.tabs[tab].view_rev + 1;
        self.tabs[tab].phase = TabPhase::Writing;
        self.tabs[tab].pending_rev = next_rev;
        self.last_result = FencingOutcome::Ok as i64;
        Ok(next_rev)
    }

    pub fn commit_ok(&mut self, tab: usize) -> Result<u64, RepositoryError> {
        if tab >= N
            || self.tabs[tab].phase != TabPhase::Writing
            || !self.holders.contains(&tab)
            || self.tabs[tab].epoch != self.writer_epoch
        {
            return Err(RepositoryError::Conflict);
        }
        let pending_rev = self.tabs[tab].pending_rev;
        self.persisted_rev = pending_rev;
        self.persisted_epoch = self.tabs[tab].epoch;
        self.tabs[tab].view_rev = pending_rev;
        self.tabs[tab].phase = TabPhase::Idle;
        self.tabs[tab].pending_rev = 0;
        self.commit_count += 1;
        self.last_result = FencingOutcome::Ok as i64;
        Ok(pending_rev)
    }

    pub fn commit_outcome_unknown(&mut self, tab: usize, persisted: bool) -> RepositoryError {
        if tab < N && self.tabs[tab].phase == TabPhase::Writing {
            if persisted {
                self.persisted_rev = self.tabs[tab].pending_rev;
                self.persisted_epoch = self.tabs[tab].epoch;
            }
            let mut blocked = false;
            let mut failure_gen = 0_u64;
            mark_recovery_required(&mut blocked, &mut failure_gen);
            self.tabs[tab].phase = if blocked {
                TabPhase::Blocked
            } else {
                TabPhase::Idle
            };
            self.tabs[tab].pending_rev = 0;
            self.commit_count += 1;
        }
        self.last_result = FencingOutcome::OutcomeUnknown as i64;
        RepositoryError::OutcomeUnknown
    }

    pub fn release_lock(&mut self, tab: usize) -> Result<(), RepositoryError> {
        if tab >= N || !self.holders.contains(&tab) || self.tabs[tab].phase == TabPhase::Writing {
            return Err(RepositoryError::Busy);
        }
        self.holders.remove(&tab);
        self.last_result = FencingOutcome::Ok as i64;
        Ok(())
    }

    pub fn stale_write_attempt(
        &mut self,
        tab: usize,
        used_epoch: u64,
    ) -> Result<(), RepositoryError> {
        if tab >= N {
            return Err(RepositoryError::Unavailable);
        }
        if check_usable(self.tabs[tab].phase == TabPhase::Blocked).is_err() {
            self.last_result = FencingOutcome::BlockedRecoveryRequired as i64;
            return Err(RepositoryError::OutcomeUnknown);
        }
        if !self.holders.contains(&tab) {
            self.last_result = FencingOutcome::NoLock as i64;
            return Err(RepositoryError::Unavailable);
        }
        if used_epoch < self.writer_epoch || used_epoch < self.persisted_epoch || used_epoch == 0 {
            self.last_result = FencingOutcome::StaleEpoch as i64;
            return Err(RepositoryError::Conflict);
        }
        self.persisted_rev = self.tabs[tab].view_rev + 1;
        self.persisted_epoch = used_epoch;
        self.tabs[tab].view_rev = self.persisted_rev;
        self.commit_count += 1;
        self.last_result = FencingOutcome::Ok as i64;
        Ok(())
    }

    pub fn recover_tab(&mut self, tab: usize) -> Result<u64, RepositoryError> {
        if tab >= N
            || self.tabs[tab].phase != TabPhase::Blocked
            || (!self.holders.is_empty() && !self.holders.contains(&tab))
        {
            return Err(RepositoryError::Busy);
        }
        self.tabs[tab].phase = TabPhase::Idle;
        self.tabs[tab].view_rev = self.persisted_rev;
        self.last_result = FencingOutcome::Ok as i64;
        Ok(self.persisted_rev)
    }
}
