use std::collections::{BTreeMap, BTreeSet};

use resource_types::{FactId, ResourceId, ResourceKind};

use crate::RuleError;
use crate::authority::SealBasis;

use super::ResourceHistory;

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
    pub fn versions(&self) -> &[FactId] {
        &self.versions
    }

    pub fn current(&self) -> Option<FactId> {
        self.versions.last().copied()
    }
}

impl ResourceHistory {
    pub(crate) fn linear_history(
        &self,
        resource: ResourceId,
        basis: SealBasis<'_>,
    ) -> Result<LinearFileHistory, RuleError> {
        Ok(LinearFileHistory {
            versions: self.ordered_history(resource, ResourceKind::File, basis)?,
        })
    }

    pub(super) fn ordered_history(
        &self,
        resource: ResourceId,
        kind: ResourceKind,
        basis: SealBasis<'_>,
    ) -> Result<Vec<FactId>, RuleError> {
        let Some(ids) = self.resources.get(&(basis.domain, resource)) else {
            return Ok(Vec::new());
        };
        let eligible = |id: &FactId| {
            let candidate = &self.facts[id];
            basis.sealed.contains(id)
                || (candidate.phase == basis.phase
                    && basis.policies.contains(&candidate.fact.body.policy))
        };

        // Ordering content must not arbitrarily choose a resource's security
        // binding. A seal fixes it; otherwise competing genesis needs evidence.
        let mut sealed = BTreeSet::new();
        let mut unsealed = BTreeSet::new();
        for id in self.genesis.get(&resource).into_iter().flatten() {
            if self.facts[id].fact.body.domain != basis.domain {
                continue;
            }
            if basis.sealed.contains(id) {
                sealed.insert(*id);
            } else if eligible(id) {
                unsealed.insert(*id);
            }
        }
        let bindings = if sealed.is_empty() { unsealed } else { sealed };
        if bindings.len() > 1 {
            return Err(RuleError::AmbiguousResource);
        }
        let Some(genesis) = bindings.first() else {
            return Ok(Vec::new());
        };
        if self.facts[genesis].fact.body.metadata.kind() != kind {
            return Err(RuleError::WrongResourceKind);
        }
        let candidates: BTreeMap<_, _> = ids
            .iter()
            .filter(|id| eligible(id) && self.facts[id].genesis == *genesis)
            .map(|id| (*id, &self.facts[id].fact))
            .collect();

        let mut remaining = BTreeMap::new();
        let mut dependents: BTreeMap<_, Vec<_>> = BTreeMap::new();
        let mut ready = BTreeSet::new();
        for (id, fact) in &candidates {
            let parents = fact.body.parents.as_slice();
            remaining.insert(*id, parents.len());
            if parents.is_empty() {
                ready.insert((fact.body.author.subject.device, *id));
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
                    let count = remaining.get_mut(&child).unwrap();
                    *count -= 1;
                    if *count == 0 {
                        ready.insert((candidates[&child].body.author.subject.device, child));
                    }
                }
            }
        }
        // A current-policy candidate may depend on unsealed closed-phase work.
        // Its missing eligible predecessor keeps it and its descendants out;
        // retained history/work is left untouched for safe republication.
        Ok(versions)
    }
}
