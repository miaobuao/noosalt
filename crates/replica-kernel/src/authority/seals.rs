use super::history::SelectedHistory;
use super::*;
use protocol_types::seal::ResourceSealProof;

#[derive(Clone)]
struct Confirmation {
    resource: ResourceId,
    controls: BTreeSet<DomainControlId>,
}

#[derive(Clone, Default)]
struct ConfirmationsInner {
    facts: BTreeMap<FactId, Confirmation>,
    by_resource: BTreeMap<ResourceId, BTreeSet<FactId>>,
}

/// Derived only from metadata proofs accepted by the original control journal.
/// Selected ancestry chooses the baseline; pending signed claims are absent.
#[derive(Clone, Default)]
pub(super) struct Confirmations {
    inner: Arc<ConfirmationsInner>,
}

impl Confirmations {
    pub fn contains(&self, fact: FactId) -> bool {
        self.inner.facts.contains_key(&fact)
    }

    pub fn check(&self, validated: &ValidatedSeal) -> Result<(), RuleError> {
        for (fact, resource) in validated.resources() {
            if self
                .inner
                .facts
                .get(fact)
                .is_some_and(|known| known.resource != *resource)
            {
                return Err(RuleError::InvalidResourceMetadata);
            }
        }
        Ok(())
    }

    fn record_one(
        inner: &mut ConfirmationsInner,
        control: DomainControlId,
        fact: FactId,
        resource: ResourceId,
        history: &SelectedHistory,
    ) {
        let confirmation = inner.facts.entry(fact).or_insert_with(|| {
            inner.by_resource.entry(resource).or_default().insert(fact);
            Confirmation {
                resource,
                controls: BTreeSet::new(),
            }
        });
        // Reconfirming an ancestor adds no evidence. Keep independent fork
        // confirmations, not one entry per later seal in a long history.
        if !confirmation
            .controls
            .iter()
            .any(|known| history.contains(control, *known))
        {
            confirmation.controls.insert(control);
        }
    }

    pub fn record(
        &mut self,
        control: DomainControlId,
        validated: &ValidatedSeal,
        history: &SelectedHistory,
    ) {
        if validated.resources().is_empty() {
            return;
        }
        let inner = Arc::make_mut(&mut self.inner);
        for (&fact, &resource) in validated.resources() {
            Self::record_one(inner, control, fact, resource, history);
        }
    }

    pub fn record_resource_facts(
        &mut self,
        control: DomainControlId,
        resource: ResourceId,
        facts: &[FactId],
        history: &SelectedHistory,
    ) -> Result<(), RuleError> {
        for fact in facts {
            if self
                .inner
                .facts
                .get(fact)
                .is_some_and(|known| known.resource != resource)
            {
                return Err(RuleError::InvalidResourceMetadata);
            }
        }
        if facts.is_empty() {
            return Ok(());
        }
        let inner = Arc::make_mut(&mut self.inner);
        for &fact in facts {
            Self::record_one(inner, control, fact, resource, history);
        }
        Ok(())
    }
}

pub(crate) struct DomainSealBasis<'a> {
    pub(crate) domain: AccessDomainId,
    pub(crate) policy: DomainControlId,
    pub(crate) phase: u64,
    pub(crate) policies: &'a PersistentSet<DomainControlId>,
    pub(crate) groups: &'a PersistentMap<GroupId, DomainGroupState>,
    confirmations: &'a Confirmations,
    history: &'a SelectedHistory,
}

/// A resource-scoped view of metadata already verified on this selected chain.
/// It is not constructed from the control's unverified seal additions.
///
/// ```compile_fail
/// use replica_kernel::authority::SealBasis;
/// fn forge() -> SealBasis<'static> {
///     SealBasis { domain: todo!(), resource: todo!(), policy: todo!(),
///                 phase: 0, policies: todo!(), confirmations: todo!(), history: todo!() }
/// }
/// ```
pub struct SealBasis<'a> {
    pub(crate) domain: AccessDomainId,
    pub(crate) resource: ResourceId,
    pub(crate) policy: DomainControlId,
    pub(crate) phase: u64,
    pub(crate) policies: &'a PersistentSet<DomainControlId>,
    pub(crate) groups: &'a PersistentMap<GroupId, DomainGroupState>,
    confirmations: &'a Confirmations,
    history: &'a SelectedHistory,
}

/// Derived proof-request boundaries for an explicit observed control, not a
/// metadata basis or current-service credential. Every resource needs a proof
/// (including absence) at each listed control. Plans may become stale; consumers
/// must still authenticate raw proofs and validate metadata at the point of use.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SealBoundaryPlan {
    domain: AccessDomainId,
    base: DomainControlId,
    through: DomainControlId,
    controls: Vec<DomainControlId>,
}

impl SealBoundaryPlan {
    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn base(&self) -> DomainControlId {
        self.base
    }

    pub fn through(&self) -> DomainControlId {
        self.through
    }

    /// Consecutive pending controls, ordered from the completed base onward.
    pub fn controls(&self) -> &[DomainControlId] {
        &self.controls
    }
}

/// Metadata validation context only; a pending policy is not a SealBasis.
pub(crate) struct ResourceSealValidationScope<'a> {
    pub(crate) domain: AccessDomainId,
    pub(crate) resource: ResourceId,
    pub(crate) phase: u64,
    pub(crate) policies: &'a PersistentSet<DomainControlId>,
}

pub(crate) struct ResourceSealValidationPath<'authority, 'proof> {
    anchor: SealBasis<'authority>,
    scopes: Vec<ResourceSealValidationScope<'authority>>,
    proofs: &'proof [(DomainControlId, ResourceSealProof)],
}

impl<'authority, 'proof> ResourceSealValidationPath<'authority, 'proof> {
    pub(crate) fn anchor(&self) -> &SealBasis<'authority> {
        &self.anchor
    }

    pub(crate) fn leaves(
        &self,
    ) -> impl Iterator<
        Item = (
            &ResourceSealValidationScope<'authority>,
            &CanonicalSet<FactId>,
        ),
    > {
        self.scopes
            .iter()
            .zip(self.proofs)
            .map(|(scope, (_, proof))| (scope, &proof.facts))
    }

    pub(crate) fn proofs(&self) -> &'proof [(DomainControlId, ResourceSealProof)] {
        self.proofs
    }
}

impl<'a> DomainSealBasis<'a> {
    pub(crate) fn for_resource(&self, resource: ResourceId) -> SealBasis<'a> {
        SealBasis {
            domain: self.domain,
            resource,
            policy: self.policy,
            phase: self.phase,
            policies: self.policies,
            groups: self.groups,
            confirmations: self.confirmations,
            history: self.history,
        }
    }
}

impl<'a> SealBasis<'a> {
    pub(crate) fn validation_scope(&self) -> ResourceSealValidationScope<'a> {
        ResourceSealValidationScope {
            domain: self.domain,
            resource: self.resource,
            phase: self.phase,
            policies: self.policies,
        }
    }

    pub(crate) fn is_confirmed(&self, id: &FactId) -> bool {
        self.confirmations.inner.facts.get(id).is_some_and(|known| {
            known.resource == self.resource
                && known
                    .controls
                    .iter()
                    .any(|control| self.history.contains(self.policy, *control))
        })
    }
}

impl Authority {
    /// Walk only the requested pending suffix to its nearest completed anchor.
    /// An explicit fork branch is allowed for metadata discovery, never chosen
    /// as a winner or granted output qualification. Ready controls (including
    /// recoveries) stop the walk; closed pending controls are rejected.
    pub fn seal_boundary_plan(
        &self,
        through: DomainControlId,
    ) -> Result<SealBoundaryPlan, RuleError> {
        let mut base = through;
        let mut controls = Vec::new();
        while !self.control_entry(base.object_id())?.ready {
            controls.push(base);
            base = self
                .pending(base)
                .ok_or(RuleError::ClosedPhase)?
                .request
                .body
                .predecessor;
        }
        controls.reverse();
        Ok(SealBoundaryPlan {
            domain: self.domain,
            base,
            through,
            controls,
        })
    }

    pub(crate) fn resource_seal_predecessor(
        &self,
        control: DomainControlId,
        resource: ResourceId,
        proof: &ResourceSealProof,
    ) -> Result<DomainControlId, RuleError> {
        self.journal.get(control.object_id())?;
        let record = self.pending(control).ok_or(RuleError::ClosedPhase)?;
        if proof.resource != resource {
            return Err(RuleError::WrongScope);
        }
        proof
            .verify(self.domain, record.request.body.action.seal)
            .map_err(|_| RuleError::NonClosedSeal)?;
        Ok(record.request.body.predecessor)
    }

    pub(crate) fn resource_seal_validation_path<'authority, 'proof>(
        &'authority self,
        resource: ResourceId,
        proofs: &'proof [(DomainControlId, ResourceSealProof)],
    ) -> Result<ResourceSealValidationPath<'authority, 'proof>, RuleError> {
        let mut anchor = None;
        let mut previous = None;
        let mut scopes = Vec::with_capacity(proofs.len());
        for (control, proof) in proofs {
            let predecessor = self.resource_seal_predecessor(*control, resource, proof)?;
            if let Some(expected) = previous {
                if predecessor != expected {
                    return Err(RuleError::NonClosedSeal);
                }
            } else {
                anchor = Some(self.seal_basis(predecessor, resource)?);
            }
            let state = &self.control_entry(predecessor.object_id())?.state;
            scopes.push(ResourceSealValidationScope {
                domain: self.domain,
                resource,
                phase: state.phase,
                policies: &state.phase_policies,
            });
            previous = Some(*control);
        }
        Ok(ResourceSealValidationPath {
            anchor: anchor.ok_or(RuleError::NonClosedSeal)?,
            scopes,
            proofs,
        })
    }

    pub fn can_settle_control_seal(
        &self,
        user: UserId,
        control: DomainControlId,
    ) -> Result<bool, RuleError> {
        if self.is_control_ready(control)? || self.is_seal_empty(control)? {
            return Ok(true);
        }
        let head = self.qualified_head()?;
        if !head.state.members.contains_key(&user) {
            return Ok(false);
        }
        let predecessor = self
            .pending(control)
            .ok_or(RuleError::ClosedPhase)?
            .request
            .body
            .predecessor;
        let policies = &self
            .control_entry(predecessor.object_id())?
            .state
            .phase_policies;
        if policies.is_empty() {
            return Ok(false);
        }
        for &policy in policies {
            let Some(source) = self.control_entry(policy.object_id())?.state.keys.as_ref() else {
                return Ok(false);
            };
            let dist = source.binding().distribution;
            let accessible = source.distribution.is_public_read()
                || self
                    .has_member_at(source.distribution.base, user)
                    .unwrap_or(false)
                || self.history_readers.contains(&(dist, user))
                || self.phase_grant_readers.contains(&(dist, user))
                || self
                    .history_grants
                    .iter()
                    .any(|(grant_control, grant_source)| {
                        self.selected_history
                            .contains(head.control(), *grant_control)
                            && grant_source.grant.plan.source.distribution == dist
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
                        self.selected_history
                            .contains(head.control(), *grant_control)
                            && grant_source.grant.source_binding.distribution == dist
                            && grant_source.grant.plan.identities.contains_key(&user)
                    });
            if !accessible {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub fn check_resource_seal_proof(
        &self,
        control: DomainControlId,
        resource: ResourceId,
        proof: &ResourceSealProof,
    ) -> Result<(), RuleError> {
        self.resource_seal_predecessor(control, resource, proof)
            .map(|_| ())
    }

    pub(crate) fn domain_seal_basis(
        &self,
        policy: DomainControlId,
    ) -> Result<DomainSealBasis<'_>, RuleError> {
        let entry = self.journal.get(policy.object_id())?;
        if !entry.ready {
            return Err(RuleError::WaitingSeal);
        }
        Ok(DomainSealBasis {
            domain: self.domain,
            policy,
            phase: entry.state.phase,
            policies: &entry.state.phase_policies,
            groups: &entry.state.groups,
            confirmations: &self.confirmations,
            history: &self.selected_history,
        })
    }

    pub fn seal_basis(
        &self,
        policy: DomainControlId,
        resource: ResourceId,
    ) -> Result<SealBasis<'_>, RuleError> {
        Ok(self.domain_seal_basis(policy)?.for_resource(resource))
    }

    pub(crate) fn confirmed_resource_facts_on(
        &self,
        settled_policy: DomainControlId,
        resource: ResourceId,
    ) -> Vec<FactId> {
        let Some(facts) = self.confirmations.inner.by_resource.get(&resource) else {
            return Vec::new();
        };
        facts
            .iter()
            .filter(|fact| {
                self.confirmations
                    .inner
                    .facts
                    .get(fact)
                    .is_some_and(|known| {
                        known
                            .controls
                            .iter()
                            .any(|control| self.selected_history.contains(settled_policy, *control))
                    })
            })
            .copied()
            .collect()
    }

    pub(crate) fn record_historical_resource_seal(
        &mut self,
        control: DomainControlId,
        resource: ResourceId,
        facts: &CanonicalSet<FactId>,
    ) -> Result<(), RuleError> {
        self.confirmations.record_resource_facts(
            control,
            resource,
            facts.as_slice(),
            &self.selected_history,
        )
    }
}

#[cfg(test)]
mod test_support;
#[cfg(test)]
pub(crate) use test_support::TestSealBasis;

#[cfg(test)]
mod tests;
