use super::history::SelectedHistory;
use super::*;
use resource_types::seal::ResourceSealProof;

struct Confirmation {
    resource: ResourceId,
    controls: BTreeSet<DomainControlId>,
}

/// Derived only from metadata proofs accepted by the original control journal.
/// Selected ancestry chooses the baseline; pending signed claims are absent.
#[derive(Default)]
pub(super) struct Confirmations {
    facts: BTreeMap<FactId, Confirmation>,
}

impl Confirmations {
    pub fn contains(&self, fact: FactId) -> bool {
        self.facts.contains_key(&fact)
    }

    pub fn check(&self, validated: &ValidatedSeal) -> Result<(), RuleError> {
        for (fact, resource) in validated.resources() {
            if self
                .facts
                .get(fact)
                .is_some_and(|known| known.resource != *resource)
            {
                return Err(RuleError::InvalidResourceMetadata);
            }
        }
        Ok(())
    }

    pub fn record(
        &mut self,
        control: DomainControlId,
        validated: &ValidatedSeal,
        history: &SelectedHistory,
    ) {
        for (fact, resource) in validated.resources() {
            let confirmation = self.facts.entry(*fact).or_insert_with(|| Confirmation {
                resource: *resource,
                controls: BTreeSet::new(),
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
    }
}

pub(crate) struct DomainSealBasis<'a> {
    pub(crate) domain: AccessDomainId,
    pub(crate) policy: DomainControlId,
    pub(crate) phase: u64,
    pub(crate) policies: &'a BTreeSet<DomainControlId>,
    confirmations: &'a Confirmations,
    history: &'a SelectedHistory,
}

/// A resource-scoped view of metadata already verified on this selected chain.
/// It is not constructed from the control's unverified seal additions.
///
/// ```compile_fail
/// use resource_core::authority::SealBasis;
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
    pub(crate) policies: &'a BTreeSet<DomainControlId>,
    confirmations: &'a Confirmations,
    history: &'a SelectedHistory,
}

/// Metadata validation context only; a pending policy is not a SealBasis.
pub(crate) struct ResourceSealValidationScope<'a> {
    pub(crate) domain: AccessDomainId,
    pub(crate) resource: ResourceId,
    pub(crate) phase: u64,
    pub(crate) policies: &'a BTreeSet<DomainControlId>,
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
        self.confirmations.facts.get(id).is_some_and(|known| {
            known.resource == self.resource
                && known
                    .controls
                    .iter()
                    .any(|control| self.history.contains(self.policy, *control))
        })
    }
}

impl Authority {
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
}

#[cfg(test)]
mod test_support;
#[cfg(test)]
pub(crate) use test_support::TestSealBasis;

#[cfg(test)]
mod tests;
