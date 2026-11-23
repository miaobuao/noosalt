use std::collections::{BTreeMap, BTreeSet};

use protocol_types::{DomainControlId, FactId, ResourceId, ResourceKind};

use super::{ResourceHistory, ResourceHistoryBasis};
use crate::RuleError;

/// A snapshot of eligible versions, oldest to current in deterministic causal
/// order. Among versions whose parents are all emitted, the smallest raw
/// (DeviceId, FactId) pair goes next. Arrival order and wall clocks are irrelevant.
///
/// The last version is selected automatically without merging file bytes or
/// deleting other versions. This snapshot proves neither body availability nor
/// durable storage, and is not a capability for reading its facts.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LinearFileHistory {
    versions: Vec<FactId>,
}

impl LinearFileHistory {
    pub(crate) fn new(versions: Vec<FactId>) -> Self {
        Self { versions }
    }

    pub fn versions(&self) -> &[FactId] {
        &self.versions
    }

    pub fn current(&self) -> Option<FactId> {
        self.versions.last().copied()
    }
}

impl ResourceHistory {
    #[cfg(test)]
    pub(crate) fn linear_history(
        &self,
        resource: ResourceId,
        basis: ResourceHistoryBasis<'_>,
    ) -> Result<LinearFileHistory, RuleError> {
        Ok(LinearFileHistory::new(self.ordered_history(
            resource,
            ResourceKind::File,
            basis,
        )?))
    }

    pub(crate) fn ordered_history(
        &self,
        resource: ResourceId,
        kind: ResourceKind,
        basis: ResourceHistoryBasis<'_>,
    ) -> Result<Vec<FactId>, RuleError> {
        if resource != basis.resource {
            return Err(RuleError::WrongScope);
        }
        let Some(ids) = self.resources.get(&(basis.domain, resource)) else {
            return Ok(Vec::new());
        };
        let Some(genesis) = self.eligible_genesis(resource, kind, &basis)? else {
            return Ok(Vec::new());
        };
        if ids.len() == 1 {
            return Ok(vec![genesis]);
        }
        if let Some(idx) = self.linear_index.get(&(basis.domain, resource))
            && let Some(tip) = idx.linear_tip
            && idx.order.len() == ids.len()
            && idx.order.first() == Some(&genesis)
            && self.is_ancestry_cached(&basis, &tip)
        {
            return Ok(idx.order.clone());
        }
        let candidates: BTreeMap<_, _> = ids
            .iter()
            .filter(|id| self.eligible(id, &basis) && self.facts[id].genesis == genesis)
            .map(|id| (*id, &self.facts[id].fact))
            .collect();

        let mut remaining = BTreeMap::new();
        let mut dependents: BTreeMap<_, Vec<_>> = BTreeMap::new();
        let mut ready = BTreeSet::new();
        for (id, fact) in &candidates {
            let parents = fact.body().parents.as_slice();
            remaining.insert(*id, parents.len());
            if parents.is_empty() {
                ready.insert((fact.body().author.subject.device, *id));
            }
            for parent in parents {
                dependents.entry(*parent).or_default().push(*id);
            }
        }

        let mut versions = Vec::new();
        while let Some((_, id)) = ready.pop_first() {
            versions.push(id);
            if let Some(children) = dependents.remove(&id) {
                for child in children {
                    if let Some(count) = remaining.get_mut(&child) {
                        *count -= 1;
                        if *count == 0 {
                            ready.insert((candidates[&child].body().author.subject.device, child));
                        }
                    }
                }
            }
        }
        // A current-policy candidate may depend on unsealed closed-phase work.
        // Its missing eligible predecessor keeps it and its descendants out;
        // retained history/work is left untouched for safe republication.
        Ok(versions)
    }

    pub(crate) fn linear_directory_tip(
        &self,
        resource: ResourceId,
        basis: &ResourceHistoryBasis<'_>,
    ) -> Result<Option<(FactId, &BTreeSet<DomainControlId>)>, RuleError> {
        if resource != basis.resource {
            return Err(RuleError::WrongScope);
        }
        let Some(ids) = self.resources.get(&(basis.domain, resource)) else {
            return Ok(None);
        };
        let Some(genesis) = self.eligible_genesis(resource, ResourceKind::Directory, basis)? else {
            return Ok(None);
        };
        if let Some(idx) = self.linear_index.get(&(basis.domain, resource))
            && let Some(tip) = idx.linear_tip
            && idx.order.len() == ids.len()
            && idx.order.first() == Some(&genesis)
            && self.is_ancestry_cached(basis, &tip)
        {
            return Ok(Some((tip, &idx.policies)));
        }
        Ok(None)
    }
}
