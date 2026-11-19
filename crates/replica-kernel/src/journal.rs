use std::collections::{BTreeMap, BTreeSet};

use protocol_types::ObjectId;

use crate::RuleError;
use crate::control::next;
use crate::lifetime::{Lifetime, Revision};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlStatus {
    Ready,
    WaitingSeal,
    Fork,
}

#[derive(Clone)]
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
    lifetime: Lifetime,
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
            lifetime: Lifetime::default(),
        }
    }

    pub fn contains(&self, id: ObjectId) -> bool {
        self.entries.contains_key(&id)
    }
    pub(crate) fn clone_snapshot(&self) -> Self
    where
        S: Clone,
    {
        self.map_snapshot(Clone::clone)
    }

    pub(crate) fn map_snapshot<T>(&self, mut map_state: impl FnMut(&S) -> T) -> Journal<T> {
        let entries = self
            .entries
            .iter()
            .map(|(id, entry)| {
                (
                    *id,
                    Entry {
                        state: map_state(&entry.state),
                        parents: entry.parents.clone(),
                        ready: entry.ready,
                        recovery: entry.recovery,
                    },
                )
            })
            .collect();
        Journal {
            entries,
            heads: self.heads.clone(),
            generation: self.generation,
            lifetime: Lifetime::default(),
        }
    }
    pub fn heads(&self) -> &BTreeSet<ObjectId> {
        &self.heads
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub(crate) fn revision(&self) -> &Revision {
        self.lifetime.revision()
    }
    pub fn invalidate(&mut self) -> Result<(), RuleError> {
        self.generation = next(self.generation)?;
        self.lifetime = Lifetime::default();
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
        self.lifetime = Lifetime::default();
        Ok(())
    }

    pub fn mark_ready(&mut self, id: ObjectId) -> Result<(), RuleError> {
        if self.get(id)?.ready {
            return Ok(());
        }
        let generation = next(self.generation)?;
        self.entries.get_mut(&id).unwrap().ready = true;
        self.generation = generation;
        self.lifetime = Lifetime::default();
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

    /// The unresolved paths plus their first completed boundaries. A recovery
    /// cannot use an older completed ancestor to roll back a trusted policy.
    pub fn pending_cut(
        &self,
        parents: &BTreeSet<ObjectId>,
    ) -> Result<BTreeSet<ObjectId>, RuleError> {
        let mut cut = BTreeSet::new();
        let mut waiting: Vec<_> = parents.iter().copied().collect();
        while let Some(id) = waiting.pop() {
            if !cut.insert(id) {
                continue;
            }
            let entry = self.get(id)?;
            if !entry.ready {
                waiting.extend(&entry.parents);
            }
        }
        Ok(cut)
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
        if allow_pending {
            if !self.pending_cut(parents)?.contains(&selected) {
                return Err(RuleError::StaleRecovery);
            }
        } else {
            for parent in parents {
                if !self.get(*parent)?.ready {
                    return Err(RuleError::WaitingSeal);
                }
            }
            if !parents.contains(&selected) {
                return Err(RuleError::StaleRecovery);
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    fn id(value: u64) -> ObjectId {
        let mut bytes = [0; 32];
        bytes[..8].copy_from_slice(&value.to_be_bytes());
        ObjectId::from_bytes(bytes)
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn deep_pending_recovery_stops_at_the_first_completed_boundary_and_keeps_an_exact_cut() {
        let mut journal = Journal::new(id(0), ());
        for sequence in 1..=4096 {
            journal
                .insert(
                    id(sequence),
                    BTreeSet::from([id(sequence - 1)]),
                    (),
                    false,
                    false,
                )
                .unwrap();
        }
        let parents = BTreeSet::from([id(4096)]);
        assert_eq!(journal.pending_cut(&parents).unwrap().len(), 4097);
        assert_eq!(
            journal.verify_recovery_with_pending(&parents, id(0)),
            Ok(())
        );
        assert_eq!(
            journal.verify_recovery(&parents, id(0)),
            Err(RuleError::WaitingSeal)
        );
        for sequence in 1..=2048 {
            journal.mark_ready(id(sequence)).unwrap();
        }
        assert_eq!(journal.pending_cut(&parents).unwrap().len(), 2049);
        assert_eq!(
            journal.verify_recovery_with_pending(&parents, id(2048)),
            Ok(())
        );
        assert_eq!(
            journal.verify_recovery_with_pending(&parents, id(2047)),
            Err(RuleError::StaleRecovery)
        );
        assert_eq!(
            journal.verify_recovery_with_pending(&parents, id(2049)),
            Err(RuleError::StaleRecovery)
        );
        assert_eq!(
            journal.verify_recovery_with_pending(&BTreeSet::from([id(2047), id(4096)]), id(2047)),
            Err(RuleError::StaleRecovery)
        );
        journal
            .insert(id(5000), parents.clone(), (), true, true)
            .unwrap();
        assert_eq!(
            journal.verify_recovery_with_pending(&parents, id(2048)),
            Ok(())
        );
        journal
            .insert(id(5001), parents.clone(), (), true, true)
            .unwrap();
        assert_eq!(journal.status(), ControlStatus::Fork);
        assert_eq!(
            journal.verify_recovery_with_pending(&parents, id(2048)),
            Ok(())
        );
    }
}
