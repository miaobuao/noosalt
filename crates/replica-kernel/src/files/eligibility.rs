use std::collections::BTreeSet;

use protocol_types::{FactId, ResourceId, ResourceKind};

use super::{OpenedResourceFact, ResourceHistory, ResourceHistoryBasis};
use crate::RuleError;

impl ResourceHistory {
    pub(super) fn eligible(&self, id: &FactId, basis: &ResourceHistoryBasis<'_>) -> bool {
        #[cfg(test)]
        self.eligibility_visits
            .set(self.eligibility_visits.get() + 1);
        let candidate = &self.facts[id];
        // A historical signature cannot establish that unconfirmed work
        // predates a known retirement. Explicitly verified history is stable.
        (candidate.fact.body().domain == basis.domain
            && candidate.fact.body().resource == basis.resource)
            && (basis.is_verified(id)
                || (candidate.phase == basis.phase
                    && basis.policies.contains(&candidate.fact.body().policy)
                    && basis.author_is_current(candidate.fact.body().author.subject)))
    }

    /// Ordering never chooses a security binding. A verified genesis wins;
    /// otherwise all eligible genesis candidates must agree unambiguously.
    pub(crate) fn eligible_genesis_kind(
        &self,
        resource: ResourceId,
        basis: &ResourceHistoryBasis<'_>,
    ) -> Result<Option<(FactId, ResourceKind)>, RuleError> {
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
            if basis.is_verified(id) {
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
        Ok(Some((
            genesis,
            self.facts[&genesis].fact.body().metadata.kind(),
        )))
    }

    pub(super) fn eligible_genesis(
        &self,
        resource: ResourceId,
        kind: ResourceKind,
        basis: &ResourceHistoryBasis<'_>,
    ) -> Result<Option<FactId>, RuleError> {
        let Some((genesis, actual)) = self.eligible_genesis_kind(resource, basis)? else {
            return Ok(None);
        };
        if actual != kind {
            return Err(RuleError::WrongResourceKind);
        }
        Ok(Some(genesis))
    }

    /// Qualify one exact version through only its necessary causal past. A
    /// verified seal already proves its ancestors; unrelated branches and
    /// display ordering have no bearing on this read capability. Retained
    /// immutable facts already form a validated DAG.
    pub(crate) fn qualify_resource_fact(
        &self,
        id: FactId,
        basis: &ResourceHistoryBasis<'_>,
    ) -> Result<&OpenedResourceFact, RuleError> {
        let candidate = self.facts.get(&id).ok_or(RuleError::MissingFact(id))?;
        if candidate.fact.body().domain != basis.domain
            || candidate.fact.body().resource != basis.resource
        {
            return Err(RuleError::WrongScope);
        }
        let genesis = self
            .eligible_genesis(
                candidate.fact.body().resource,
                candidate.fact.body().metadata.kind(),
                basis,
            )?
            .ok_or(RuleError::ClosedPhase)?;
        self.qualify_under_genesis(id, genesis, basis)
    }

    pub(super) fn qualify_under_genesis(
        &self,
        id: FactId,
        genesis: FactId,
        basis: &ResourceHistoryBasis<'_>,
    ) -> Result<&OpenedResourceFact, RuleError> {
        let candidate = self.facts.get(&id).ok_or(RuleError::MissingFact(id))?;
        if candidate.fact.body().domain != basis.domain
            || candidate.fact.body().resource != basis.resource
        {
            return Err(RuleError::WrongScope);
        }
        if candidate.genesis != genesis {
            return Err(RuleError::ClosedPhase);
        }
        if self.is_ancestry_cached(basis, &id) {
            return Ok(&candidate.fact);
        }
        let mut pending = vec![id];
        let mut visited = BTreeSet::new();
        while let Some(cur) = pending.pop() {
            if !visited.insert(cur) || self.is_ancestry_cached(basis, &cur) {
                continue;
            }
            let current = self.facts.get(&cur).ok_or(RuleError::MissingFact(cur))?;
            if current.genesis != genesis || !self.eligible(&cur, basis) {
                return Err(RuleError::ClosedPhase);
            }
            if !basis.is_verified(&cur) {
                pending.extend(current.fact.body().parents.as_slice());
            }
        }
        Ok(&candidate.fact)
    }
}

#[cfg(test)]
mod tests;
