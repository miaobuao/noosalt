use crate::keys::HistoryGrantPlan;

use super::*;

/// Derived selected-state ancestry, not another control journal. Binary jumps
/// are built only on control changes; grant checks do not scan lifetime history.
pub(super) struct SelectedHistory {
    entries: BTreeMap<DomainControlId, SelectedControl>,
}

pub(super) struct SelectedControl {
    depth: u64,
    ancestors: Vec<DomainControlId>,
}

impl SelectedHistory {
    pub fn new(genesis: DomainControlId) -> Self {
        Self {
            entries: BTreeMap::from([(
                genesis,
                SelectedControl {
                    depth: 0,
                    ancestors: Vec::new(),
                },
            )]),
        }
    }

    pub fn successor(&self, parent: DomainControlId) -> Result<SelectedControl, RuleError> {
        let previous = self
            .entries
            .get(&parent)
            .ok_or(RuleError::MissingControl(parent.object_id()))?;
        let mut ancestors = vec![parent];
        for level in 0.. {
            let entry = &self.entries[&ancestors[level]];
            let Some(ancestor) = entry.ancestors.get(level) else {
                break;
            };
            ancestors.push(*ancestor);
        }
        Ok(SelectedControl {
            depth: next(previous.depth)?,
            ancestors,
        })
    }

    pub fn insert(&mut self, id: DomainControlId, entry: SelectedControl) {
        self.entries.insert(id, entry);
    }

    fn contains(&self, mut base: DomainControlId, policy: DomainControlId) -> bool {
        let (Some(current), Some(target)) = (self.entries.get(&base), self.entries.get(&policy))
        else {
            return false;
        };
        let Some(mut distance) = current.depth.checked_sub(target.depth) else {
            return false;
        };
        while distance != 0 {
            let level = distance.trailing_zeros() as usize;
            base = self.entries[&base].ancestors[level];
            distance &= distance - 1;
        }
        base == policy
    }
}

impl Authority {
    pub(crate) fn check_history_grant_requester(
        &self,
        requester: UserId,
        plan: &HistoryGrantPlan,
    ) -> Result<(), RuleError> {
        self.require_management()?;
        let recipients = &plan.recipients;
        let previous = self.control_entry(recipients.base.object_id())?;
        // Check the signed public binding even while its metadata seal is
        // pending. Material and publication APIs still require completion.
        let source = self
            .control_entry(plan.policy.object_id())?
            .state
            .keys
            .as_ref()
            .ok_or(RuleError::WaitingKeys)?
            .binding();
        if recipients.domain != self.domain
            || source != &plan.source
            || recipients.phase != source.context.phase
            || recipients.profile != source.context.profile
            || recipients.phase >= previous.state.phase
            || !self.selected_history.contains(recipients.base, plan.policy)
        {
            return Err(RuleError::WrongScope);
        }
        let role = previous
            .state
            .members
            .get(&requester)
            .map(|member| member.role)
            .ok_or(RuleError::NotAuthorized)?;
        if recipients.identities.is_empty() {
            return Err(RuleError::InvalidChange);
        }
        for user in recipients.identities.keys() {
            let target = previous
                .state
                .members
                .get(user)
                .map(|member| member.role)
                .ok_or(RuleError::NotAuthorized)?;
            if !role.can_manage(target) {
                return Err(RuleError::NotAuthorized);
            }
        }
        Ok(())
    }

    pub(crate) fn history_grant_source(
        &self,
        control: DomainControlId,
    ) -> Result<&Arc<HistoryGrantSource>, RuleError> {
        self.require_management()?;
        let (current, _) = self.journal.current()?;
        let entry = self.journal.get(control.object_id())?;
        if !entry.ready {
            return Err(RuleError::WaitingSeal);
        }
        if !self
            .selected_history
            .contains(DomainControlId::from_object_id(current), control)
        {
            return Err(RuleError::NotAuthorized);
        }
        self.history_grants
            .get(&control)
            .ok_or(RuleError::InvalidChange)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn selected_ancestry_jumps_across_deep_histories_without_merging_recovery_siblings() {
        fn id(value: u64) -> DomainControlId {
            let mut bytes = [0; 32];
            bytes[..8].copy_from_slice(&value.to_be_bytes());
            DomainControlId::from_object_id(ObjectId::from_bytes(bytes))
        }
        let mut history = SelectedHistory::new(id(0));
        for sequence in 1..=4096 {
            let entry = history.successor(id(sequence - 1)).unwrap();
            assert!(entry.ancestors.len() <= 13);
            history.insert(id(sequence), entry);
        }
        for ancestor in [0, 1, 1023, 1024, 2047, 2048, 4095, 4096] {
            assert!(history.contains(id(4096), id(ancestor)));
            if ancestor != 4096 {
                assert!(!history.contains(id(ancestor), id(4096)));
            }
        }
        let sibling = history.successor(id(1023)).unwrap();
        history.insert(id(4097), sibling);
        let recovered = history.successor(id(4097)).unwrap();
        history.insert(id(4098), recovered);
        assert!(history.contains(id(4098), id(0)));
        assert!(history.contains(id(4098), id(1023)));
        assert!(!history.contains(id(4098), id(1024)));
        assert!(!history.contains(id(4098), id(4096)));
        assert!(!history.contains(id(4096), id(4097)));
    }
}
