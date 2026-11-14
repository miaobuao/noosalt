use std::collections::BTreeSet;

use resource_types::{FactId, ResourceId, ResourceKind};

use crate::RuleError;
use crate::authority::SealBasis;

use super::ResourceHistory;

impl ResourceHistory {
    pub(super) fn eligible(&self, id: &FactId, basis: &SealBasis<'_>) -> bool {
        #[cfg(test)]
        self.eligibility_visits
            .set(self.eligibility_visits.get() + 1);
        let candidate = &self.facts[id];
        (candidate.fact.body().domain == basis.domain
            && candidate.fact.body().resource == basis.resource)
            && (basis.is_confirmed(id)
                || (candidate.phase == basis.phase
                    && basis.policies.contains(&candidate.fact.body().policy)))
    }

    /// Ordering never chooses a security binding. A confirmed genesis wins;
    /// otherwise all eligible genesis candidates must agree unambiguously.
    pub(super) fn eligible_genesis(
        &self,
        resource: ResourceId,
        kind: ResourceKind,
        basis: &SealBasis<'_>,
    ) -> Result<Option<FactId>, RuleError> {
        if resource != basis.resource {
            return Err(RuleError::WrongScope);
        }
        let mut sealed = BTreeSet::new();
        let mut unsealed = BTreeSet::new();
        for id in self
            .genesis
            .get(&(basis.domain, resource))
            .into_iter()
            .flat_map(|bindings| &bindings.ids)
        {
            if basis.is_confirmed(id) {
                sealed.insert(*id);
            } else if self.eligible(id, basis) {
                unsealed.insert(*id);
            }
        }
        let bindings = if sealed.is_empty() { unsealed } else { sealed };
        if bindings.len() > 1 {
            return Err(RuleError::AmbiguousResource);
        }
        let Some(genesis) = bindings.first().copied() else {
            return Ok(None);
        };
        if self.facts[&genesis].fact.body().metadata.kind() != kind {
            return Err(RuleError::WrongResourceKind);
        }
        Ok(Some(genesis))
    }

    /// Qualify one exact version through only its necessary causal past. A
    /// verified seal already proves its ancestors; unrelated branches and
    /// display ordering have no bearing on this read capability. Retained
    /// immutable facts already form a validated DAG.
    pub(crate) fn qualify_file_version(
        &self,
        version: FactId,
        basis: &SealBasis<'_>,
    ) -> Result<(), RuleError> {
        let candidate = self
            .facts
            .get(&version)
            .ok_or(RuleError::MissingFact(version))?;
        if candidate.fact.body().domain != basis.domain
            || candidate.fact.body().resource != basis.resource
        {
            return Err(RuleError::WrongScope);
        }
        if candidate.fact.body().metadata.kind() != ResourceKind::File {
            return Err(RuleError::WrongResourceKind);
        }
        let genesis = self
            .eligible_genesis(candidate.fact.body().resource, ResourceKind::File, basis)?
            .ok_or(RuleError::ClosedPhase)?;
        let mut pending = vec![version];
        let mut visited = BTreeSet::new();
        while let Some(id) = pending.pop() {
            if !visited.insert(id) {
                continue;
            }
            let candidate = self.facts.get(&id).ok_or(RuleError::MissingFact(id))?;
            if candidate.genesis != genesis || !self.eligible(&id, basis) {
                return Err(RuleError::ClosedPhase);
            }
            if !basis.is_confirmed(&id) {
                pending.extend(candidate.fact.body().parents.as_slice());
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
