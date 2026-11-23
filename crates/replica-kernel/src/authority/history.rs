use crate::keys::HistoryGrantPlan;

use super::*;

/// Derived selected-state ancestry, not another control journal. Binary jumps
/// are built only on control changes; grant checks do not scan lifetime history.
#[derive(Clone)]
pub(super) struct SelectedHistory {
    entries: PersistentMap<DomainControlId, Arc<SelectedControl>>,
}

#[derive(Clone)]
pub(super) struct SelectedControl {
    depth: u64,
    ancestors: Vec<DomainControlId>,
}

impl SelectedHistory {
    pub fn new(genesis: DomainControlId) -> Self {
        Self {
            entries: PersistentMap::from([(
                genesis,
                Arc::new(SelectedControl {
                    depth: 0,
                    ancestors: Vec::new(),
                }),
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
            let ancestor_id = ancestors[level];
            let entry = self
                .entries
                .get(&ancestor_id)
                .ok_or(RuleError::MissingControl(ancestor_id.object_id()))?;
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
        self.entries.insert(id, Arc::new(entry));
    }

    pub(super) fn depth(&self, id: DomainControlId) -> Option<u64> {
        self.entries.get(&id).map(|entry| entry.depth)
    }

    pub(super) fn contains(&self, mut base: DomainControlId, policy: DomainControlId) -> bool {
        let (Some(current), Some(target)) = (self.entries.get(&base), self.entries.get(&policy))
        else {
            return false;
        };
        let Some(mut distance) = current.depth.checked_sub(target.depth) else {
            return false;
        };
        while distance != 0 {
            let level = distance.trailing_zeros() as usize;
            let Some(&next_base) = self
                .entries
                .get(&base)
                .and_then(|entry| entry.ancestors.get(level))
            else {
                return false;
            };
            base = next_base;
            distance &= distance - 1;
        }
        base == policy
    }

    pub(super) fn chain(
        &self,
        mut current: DomainControlId,
    ) -> Result<Vec<DomainControlId>, RuleError> {
        let entry = self
            .entries
            .get(&current)
            .ok_or(RuleError::MissingControl(current.object_id()))?;
        let capacity = usize::try_from(entry.depth)
            .unwrap_or(self.entries.len())
            .saturating_add(1)
            .min(self.entries.len());
        let mut chain = Vec::with_capacity(capacity);
        loop {
            chain.push(current);
            let Some(&parent) = self
                .entries
                .get(&current)
                .and_then(|entry| entry.ancestors.first())
            else {
                break;
            };
            current = parent;
        }
        chain.reverse();
        Ok(chain)
    }
}

impl Authority {
    /// First policy carrying each distinct selected phase distribution.
    pub fn selected_phase_key_policies(&self) -> Result<Vec<DomainControlId>, RuleError> {
        let head = self.qualified_head()?;
        let mut previous = None;
        let mut policies = Vec::new();
        for control in self.selected_chain(head.control())? {
            let source = self.journal.get(control.object_id())?.state.keys.as_ref();
            if let Some(source) = source
                && !previous.is_some_and(|previous| Arc::ptr_eq(previous, source))
            {
                policies.push(control);
            }
            previous = source;
        }
        Ok(policies)
    }

    /// Grants on the selected live branch, whether or not their seals settled.
    pub fn selected_history_grants(&self) -> Result<Vec<DomainControlId>, RuleError> {
        let head = self.qualified_head()?;
        Ok(self
            .history_grants
            .keys()
            .filter(|id| self.selected_history.contains(head.control(), **id))
            .copied()
            .collect())
    }

    pub(crate) fn selected_chain(
        &self,
        tip: DomainControlId,
    ) -> Result<Vec<DomainControlId>, RuleError> {
        self.selected_history.chain(tip)
    }

    /// Check source disclosure at an explicit `(settled_policy, reader_policy)`
    /// pair on the selected chain: `source_policy` may lie up to `reader_policy`
    /// (for facts under a pending policy), while `HistoryGrant`s must be settled
    /// at or before `settled_policy`.
    pub(crate) fn can_disclose_source_at(
        &self,
        settled_policy: DomainControlId,
        reader_policy: DomainControlId,
        user: UserId,
        policy: DomainControlId,
    ) -> Result<(), RuleError> {
        if !self.is_admitted_member_at(settled_policy, user)?
            || !self.has_member_at(reader_policy, user)?
            || !self
                .selected_history
                .contains(reader_policy, settled_policy)
            || !self.selected_history.contains(reader_policy, policy)
        {
            return Err(RuleError::NotAuthorized);
        }
        let entry = self.journal.get(policy.object_id())?;
        let source = entry.state.keys.as_ref().ok_or(RuleError::WaitingKeys)?;
        if self
            .has_member_at(source.distribution.base, user)
            .unwrap_or(false)
        {
            return Ok(());
        }
        let distribution = source.binding().distribution;
        let granted = self
            .history_grants
            .iter()
            .any(|(grant_control, grant_source)| {
                self.journal
                    .get(grant_control.object_id())
                    .is_ok_and(|grant_entry| grant_entry.ready)
                    && self
                        .selected_history
                        .contains(settled_policy, *grant_control)
                    && grant_source.grant.plan.source.distribution == distribution
                    && grant_source
                        .grant
                        .plan
                        .recipients
                        .identities
                        .contains_key(&user)
            })
            || self
                .phase_grants
                .iter()
                .any(|(grant_control, grant_source)| {
                    self.journal
                        .get(grant_control.object_id())
                        .is_ok_and(|grant_entry| grant_entry.ready)
                        && self
                            .selected_history
                            .contains(settled_policy, *grant_control)
                        && grant_source.grant.source_binding.distribution == distribution
                        && grant_source.grant.plan.identities.contains_key(&user)
                });
        if granted {
            Ok(())
        } else {
            Err(RuleError::NotAuthorized)
        }
    }

    /// Current service and disclosure of this exact source are independent.
    /// Original readers keep their history; joining a later phase does not
    /// silently grant private metadata retained for seal validation.
    /// Resource reads and incoming replica preflight check their own runtime
    /// scope separately. A pending policy can inherit an old source, but its
    /// pending grant authorizes none.
    pub(crate) fn can_disclose_source(
        &self,
        user: UserId,
        policy: DomainControlId,
    ) -> Result<(), RuleError> {
        self.can_read_content(user)?;
        let entry = self.journal.get(policy.object_id())?;
        let source = entry.state.keys.as_ref().ok_or(RuleError::WaitingKeys)?;
        if self.visibility == protocol_types::DomainVisibility::PublicRead
            && source.distribution.is_public_read()
        {
            return Ok(());
        }
        let dist = source.binding().distribution;
        if self
            .has_member_at(source.distribution.base, user)
            .unwrap_or(false)
            || self.history_readers.contains(&(dist, user))
            || self.phase_grant_readers.contains(&(dist, user))
        {
            Ok(())
        } else {
            Err(RuleError::NotAuthorized)
        }
    }

    pub(crate) fn can_disclose_public_read_source(
        &self,
        policy: DomainControlId,
    ) -> Result<(), RuleError> {
        let head = self.qualified_head()?;
        if head.state.visibility != protocol_types::DomainVisibility::PublicRead {
            return Err(RuleError::NotAuthorized);
        }
        let entry = self.journal.get(policy.object_id())?;
        let source = entry.state.keys.as_ref().ok_or(RuleError::WaitingKeys)?;
        if source.distribution.is_public_read() {
            Ok(())
        } else {
            Err(RuleError::NotAuthorized)
        }
    }

    pub(super) fn index_completed_history_grant(&mut self, control: DomainControlId) {
        let Some(source) = self.history_grants.get(&control) else {
            return;
        };
        let Some(&head) = self.journal.heads().first() else {
            return;
        };
        if !self
            .journal
            .get(control.object_id())
            .is_ok_and(|entry| entry.ready)
            || self.status() == ControlStatus::Fork
            || !self
                .selected_history
                .contains(DomainControlId::from_object_id(head), control)
        {
            return;
        }
        let distribution = source.grant.plan.source.distribution;
        let readers = Arc::make_mut(&mut self.history_readers);
        readers.extend(
            source
                .grant
                .plan
                .recipients
                .identities
                .keys()
                .map(|user| (distribution, *user)),
        );
    }

    pub(super) fn index_completed_phase_grant(&mut self, control: DomainControlId) {
        let Some(source) = self.phase_grants.get(&control) else {
            return;
        };
        let Some(&head) = self.journal.heads().first() else {
            return;
        };
        if !self
            .journal
            .get(control.object_id())
            .is_ok_and(|entry| entry.ready)
            || self.status() == ControlStatus::Fork
            || !self
                .selected_history
                .contains(DomainControlId::from_object_id(head), control)
        {
            return;
        }
        let distribution = source.grant.source_binding.distribution;
        let readers = Arc::make_mut(&mut self.phase_grant_readers);
        readers.extend(
            source
                .grant
                .plan
                .identities
                .keys()
                .map(|user| (distribution, *user)),
        );
    }

    /// Recovery may select a different branch. Rebuild only at that boundary;
    /// ordinary completion is incremental and output never walks grant history.
    pub(super) fn rebuild_history_readers(&mut self) {
        if !self.history_readers.is_empty() {
            Arc::make_mut(&mut self.history_readers).clear();
        }
        let completed: Vec<_> = self
            .history_grants
            .keys()
            .filter(|id| {
                self.journal
                    .get(id.object_id())
                    .is_ok_and(|entry| entry.ready)
            })
            .copied()
            .collect();
        for control in completed {
            self.index_completed_history_grant(control);
        }
        self.rebuild_phase_grant_readers();
    }

    pub(super) fn rebuild_phase_grant_readers(&mut self) {
        if !self.phase_grant_readers.is_empty() {
            Arc::make_mut(&mut self.phase_grant_readers).clear();
        }
        let completed: Vec<_> = self
            .phase_grants
            .keys()
            .filter(|id| {
                self.journal
                    .get(id.object_id())
                    .is_ok_and(|entry| entry.ready)
            })
            .copied()
            .collect();
        for control in completed {
            self.index_completed_phase_grant(control);
        }
    }

    pub(crate) fn check_history_grant_requester(
        &self,
        requester: UserId,
        plan: &HistoryGrantPlan,
    ) -> Result<(), RuleError> {
        self.require_management()?;
        let recipients = &plan.recipients;
        let previous = self.control_entry(recipients.base.object_id())?;
        // Check public evidence even while its metadata seal is pending.
        // Receipt and publication establish their own independent conditions.
        let source = self.control_phase_secret_source(plan.policy)?;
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
        self.selected_history_grant_source(DomainControlId::from_object_id(current), control)
    }

    /// Receiving one's signed material is not completion of its metadata seal
    /// or membership. Only selected, still-live public control evidence is used.
    pub(crate) fn history_material_source(
        &self,
        control: DomainControlId,
    ) -> Result<&Arc<HistoryGrantSource>, RuleError> {
        self.require_management()?;
        if self.status() == ControlStatus::Fork {
            return Err(RuleError::ControlFork);
        }
        let &current = self.journal.heads().first().ok_or(RuleError::ControlFork)?;
        let source =
            self.selected_history_grant_source(DomainControlId::from_object_id(current), control)?;
        let state = &self.journal.get(current)?.state;
        if source
            .grant
            .plan
            .recipients
            .identities
            .keys()
            .any(|user| !state.members.contains_key(user))
        {
            return Err(RuleError::NotAuthorized);
        }
        Ok(source)
    }

    /// Whether the current settled active phase key distribution already covers
    /// `user` at `user_control` (directly or via a settled `PhaseAccessGrant`).
    pub fn current_phase_includes_user_control(
        &self,
        user: UserId,
        user_control: UserControlId,
    ) -> bool {
        let Ok(head) = self.qualified_head() else {
            return false;
        };
        let Some(source) = self
            .journal
            .get(head.control().object_id())
            .ok()
            .and_then(|entry| entry.state.keys.as_ref())
        else {
            return false;
        };
        if source.user_control_for(user) == Some(user_control) {
            return true;
        }
        let distribution = source.binding().distribution;
        self.phase_grants
            .iter()
            .any(|(grant_control, grant_source)| {
                self.journal
                    .get(grant_control.object_id())
                    .is_ok_and(|grant_entry| grant_entry.ready)
                    && self
                        .selected_history
                        .contains(head.control(), *grant_control)
                    && grant_source.grant.source_binding.distribution == distribution
                    && grant_source.grant.plan.identities.get(&user) == Some(&user_control)
            })
    }

    /// Whether the current settled active phase key distribution excludes `user`.
    pub fn current_phase_excludes_user(&self, user: UserId) -> bool {
        let Ok(head) = self.qualified_head() else {
            return false;
        };
        let Some(source) = self
            .journal
            .get(head.control().object_id())
            .ok()
            .and_then(|entry| entry.state.keys.as_ref())
        else {
            return false;
        };
        if self
            .has_member_at(source.distribution.base, user)
            .unwrap_or(false)
        {
            return false;
        }
        let distribution = source.binding().distribution;
        !self
            .phase_grants
            .iter()
            .any(|(grant_control, grant_source)| {
                self.selected_history
                    .contains(head.control(), *grant_control)
                    && grant_source.grant.source_binding.distribution == distribution
                    && grant_source.grant.plan.identities.contains_key(&user)
            })
    }

    /// Whether `policy` is already disclosed to `(user, user_control)` directly
    /// in its phase distribution or via a settled selected `GrantHistory` or `PhaseAccessGrant`.
    pub fn has_settled_history_grant(
        &self,
        policy: DomainControlId,
        user: UserId,
        user_control: UserControlId,
    ) -> bool {
        let Ok(head) = self.qualified_head() else {
            return false;
        };
        let Ok(entry) = self.journal.get(policy.object_id()) else {
            return false;
        };
        let Some(source) = entry.state.keys.as_ref() else {
            return false;
        };
        if source.user_control_for(user) == Some(user_control) {
            return true;
        }
        let distribution = source.binding().distribution;
        self.history_grants
            .iter()
            .any(|(grant_control, grant_source)| {
                self.journal
                    .get(grant_control.object_id())
                    .is_ok_and(|grant_entry| grant_entry.ready)
                    && self
                        .selected_history
                        .contains(head.control(), *grant_control)
                    && grant_source.grant.plan.source.distribution == distribution
                    && grant_source.grant.plan.recipients.identities.get(&user)
                        == Some(&user_control)
            })
            || self
                .phase_grants
                .iter()
                .any(|(grant_control, grant_source)| {
                    self.journal
                        .get(grant_control.object_id())
                        .is_ok_and(|grant_entry| grant_entry.ready)
                        && self
                            .selected_history
                            .contains(head.control(), *grant_control)
                        && grant_source.grant.source_binding.distribution == distribution
                        && grant_source.grant.plan.identities.get(&user) == Some(&user_control)
                })
    }

    fn selected_history_grant_source(
        &self,
        current: DomainControlId,
        control: DomainControlId,
    ) -> Result<&Arc<HistoryGrantSource>, RuleError> {
        self.control_entry(control.object_id())?;
        if !self.selected_history.contains(current, control) {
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
