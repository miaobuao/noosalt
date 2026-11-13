use std::collections::{BTreeMap, BTreeSet};

use resource_types::ObjectId;

use crate::RuleError;
use crate::control::next;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlStatus {
    Ready,
    WaitingSeal,
    Fork,
}

pub(crate) struct Entry<S> {
    pub state: S,
    pub parents: BTreeSet<ObjectId>,
    pub ready: bool,
    recovery: bool,
}

pub(crate) struct Journal<S> {
    entries: BTreeMap<ObjectId, Entry<S>>,
    heads: BTreeSet<ObjectId>,
    generation: u64,
}

impl<S> Journal<S> {
    pub fn new(id: ObjectId, state: S) -> Self {
        Self {
            entries: BTreeMap::from([(
                id,
                Entry {
                    state,
                    parents: BTreeSet::new(),
                    ready: true,
                    recovery: false,
                },
            )]),
            heads: BTreeSet::from([id]),
            generation: 0,
        }
    }

    pub fn contains(&self, id: ObjectId) -> bool {
        self.entries.contains_key(&id)
    }
    pub fn heads(&self) -> &BTreeSet<ObjectId> {
        &self.heads
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn invalidate(&mut self) -> Result<(), RuleError> {
        self.generation = next(self.generation)?;
        Ok(())
    }

    pub fn get(&self, id: ObjectId) -> Result<&Entry<S>, RuleError> {
        self.entries.get(&id).ok_or(RuleError::MissingControl(id))
    }

    pub fn status(&self) -> ControlStatus {
        if self.heads.len() != 1 {
            ControlStatus::Fork
        } else if !self.entries[self.heads.first().unwrap()].ready {
            ControlStatus::WaitingSeal
        } else {
            ControlStatus::Ready
        }
    }

    pub fn current(&self) -> Result<(ObjectId, &S), RuleError> {
        match self.status() {
            ControlStatus::Fork => Err(RuleError::ControlFork),
            ControlStatus::WaitingSeal => Err(RuleError::WaitingSeal),
            ControlStatus::Ready => {
                let id = *self.heads.first().unwrap();
                Ok((id, &self.entries[&id].state))
            }
        }
    }

    pub fn insert(
        &mut self,
        id: ObjectId,
        parents: BTreeSet<ObjectId>,
        state: S,
        ready: bool,
        recovery: bool,
    ) -> Result<(), RuleError> {
        if self.contains(id) {
            return Ok(());
        }
        for parent in &parents {
            self.get(*parent)?;
        }
        let generation = next(self.generation)?;
        for parent in &parents {
            self.heads.remove(parent);
        }
        self.heads.insert(id);
        self.entries.insert(
            id,
            Entry {
                state,
                parents,
                ready,
                recovery,
            },
        );
        self.generation = generation;
        Ok(())
    }

    pub fn mark_ready(&mut self, id: ObjectId) -> Result<(), RuleError> {
        if self.get(id)?.ready {
            return Ok(());
        }
        let generation = next(self.generation)?;
        self.entries.get_mut(&id).unwrap().ready = true;
        self.generation = generation;
        Ok(())
    }

    pub fn verify_recovery(
        &self,
        parents: &BTreeSet<ObjectId>,
        selected: ObjectId,
    ) -> Result<(), RuleError> {
        self.verify_recovery_cut(parents, selected, false)
    }

    pub fn verify_recovery_with_pending(
        &self,
        parents: &BTreeSet<ObjectId>,
        selected: ObjectId,
    ) -> Result<(), RuleError> {
        self.verify_recovery_cut(parents, selected, true)
    }

    fn verify_recovery_cut(
        &self,
        parents: &BTreeSet<ObjectId>,
        selected: ObjectId,
        allow_pending: bool,
    ) -> Result<(), RuleError> {
        if parents.is_empty() || !self.get(selected)?.ready {
            return Err(RuleError::StaleRecovery);
        }
        let mut valid_base = parents.contains(&selected);
        for parent in parents {
            let entry = self.get(*parent)?;
            if !entry.ready {
                if !allow_pending {
                    return Err(RuleError::WaitingSeal);
                }
                valid_base |= entry.parents.contains(&selected);
            }
        }
        if !valid_base {
            return Err(RuleError::StaleRecovery);
        }
        // The cut must be exact: adding an ancestor cannot select an older
        // policy. Concurrent recoveries at the same cut instead expose a fork.
        let mut represented = BTreeSet::new();
        for head in &self.heads {
            if parents.contains(head) {
                represented.insert(*head);
            } else {
                let entry = self.get(*head)?;
                if !entry.recovery || entry.parents != *parents {
                    return Err(RuleError::StaleRecovery);
                }
                represented.extend(&entry.parents);
            }
        }
        if represented != *parents {
            return Err(RuleError::StaleRecovery);
        }
        Ok(())
    }
}
