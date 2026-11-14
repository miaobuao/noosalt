use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use resource_types::seal::{HistorySeal, HistorySealIndex};
use resource_types::{AccessDomainId, CanonicalSet, DomainControlId, FactId, ResourceId};

use crate::RuleError;
use crate::authority::{DomainSealBasis, SealBasis, WriterAuthorization};

use super::directory::EntryLineage;
use super::{OpenedResourceFact, ResourceMetadata};

pub(crate) struct ValidatedResourceFact {
    pub(super) fact: OpenedResourceFact,
    pub(super) phase: u64,
    pub(super) genesis: FactId,
    pub(super) entry: Option<EntryLineage>,
}

impl ValidatedResourceFact {
    pub(crate) fn fact(&self) -> &OpenedResourceFact {
        &self.fact
    }
}

/// Only resource-metadata validation can create this proof, not an administrator signature.
///
/// ```compile_fail
/// use resource_core::files::ValidatedSeal;
/// fn forge() -> ValidatedSeal {
///     ValidatedSeal { domain: todo!(), base: todo!(), seal: todo!(), resources: todo!() }
/// }
/// ```
pub struct ValidatedSeal {
    domain: AccessDomainId,
    base: DomainControlId,
    seal: HistorySeal,
    resources: BTreeMap<FactId, ResourceId>,
}

impl ValidatedSeal {
    pub(crate) fn matches(
        &self,
        domain: AccessDomainId,
        base: DomainControlId,
        seal: HistorySeal,
    ) -> bool {
        self.domain == domain && self.base == base && self.seal == seal
    }

    pub(crate) fn resources(&self) -> &BTreeMap<FactId, ResourceId> {
        &self.resources
    }

    #[cfg(test)]
    pub(crate) fn synthetic(
        domain: AccessDomainId,
        base: DomainControlId,
        resources: BTreeMap<FactId, ResourceId>,
    ) -> Self {
        Self {
            domain,
            base,
            seal: HistorySeal::empty(domain),
            resources,
        }
    }
}

#[derive(Default)]
pub(crate) struct ResourceHistory {
    pub(super) facts: BTreeMap<FactId, ValidatedResourceFact>,
    pub(super) genesis: BTreeMap<(AccessDomainId, ResourceId), GenesisBindings>,
    pub(super) resources: BTreeMap<(AccessDomainId, ResourceId), BTreeSet<FactId>>,
    #[cfg(test)]
    pub(super) eligibility_visits: std::cell::Cell<usize>,
}

pub(super) struct GenesisBindings {
    pub ids: BTreeSet<FactId>,
    /// Runtime invalidation only, not a winner or an authorization proof.
    pub revision: Arc<()>,
}

impl ResourceHistory {
    pub(crate) fn fact_count(&self) -> u64 {
        self.facts.len() as u64
    }

    pub(crate) fn contains_resource(&self, domain: AccessDomainId, resource: ResourceId) -> bool {
        self.resources.contains_key(&(domain, resource))
    }

    pub(crate) fn fact(&self, id: FactId) -> Option<&OpenedResourceFact> {
        self.facts.get(&id).map(|fact| &fact.fact)
    }

    pub(crate) fn binding_revision(
        &self,
        domain: AccessDomainId,
        resource: ResourceId,
    ) -> Option<&Arc<()>> {
        self.genesis
            .get(&(domain, resource))
            .map(|bindings| &bindings.revision)
    }

    pub(crate) fn validate(
        &self,
        fact: &OpenedResourceFact,
        authorization: &WriterAuthorization,
    ) -> Result<ValidatedResourceFact, RuleError> {
        let body = fact.body();
        if authorization.domain != body.domain
            || authorization.policy != body.policy
            || authorization.device != body.author
        {
            return Err(RuleError::WrongScope);
        }
        if matches!(&body.metadata, ResourceMetadata::File(file) if file.content.domain() != body.domain)
        {
            return Err(RuleError::InvalidResourceMetadata);
        }
        let genesis = if body.is_genesis() {
            if matches!(&body.metadata, ResourceMetadata::File(file) if file.adopted_from.is_some())
            {
                return Err(RuleError::InvalidResourceMetadata);
            }
            fact.id()
        } else {
            let mut genesis = None;
            for parent in body.parents.as_slice() {
                let previous = self
                    .facts
                    .get(parent)
                    .ok_or(RuleError::MissingFact(*parent))?;
                let previous_body = previous.fact.body();
                if previous_body.domain != body.domain
                    || previous_body.resource != body.resource
                    || previous_body.profile != body.profile
                    || previous_body.metadata.kind() != body.metadata.kind()
                    || genesis.is_some_and(|id| id != previous.genesis)
                {
                    return Err(RuleError::InvalidResourceMetadata);
                }
                genesis = Some(previous.genesis);
            }
            genesis.unwrap()
        };
        let entry = self.validate_directory(fact)?;
        Ok(ValidatedResourceFact {
            fact: fact.clone(),
            phase: authorization.phase,
            genesis,
            entry,
        })
    }

    pub(crate) fn retain(&mut self, validated: ValidatedResourceFact) {
        let id = validated.fact.id();
        if self.facts.contains_key(&id) {
            return;
        }
        let body = validated.fact.body();
        if body.is_genesis() {
            self.genesis
                .entry((body.domain, body.resource))
                .and_modify(|bindings| {
                    bindings.ids.insert(id);
                    bindings.revision = Arc::new(());
                })
                .or_insert_with(|| GenesisBindings {
                    ids: BTreeSet::from([id]),
                    revision: Arc::new(()),
                });
        }
        self.resources
            .entry((body.domain, body.resource))
            .or_default()
            .insert(id);
        self.facts.insert(id, validated);
    }

    pub(super) fn causal_past(
        &self,
        parents: &CanonicalSet<FactId>,
    ) -> Result<BTreeSet<FactId>, RuleError> {
        let mut pending = parents.as_slice().to_vec();
        let mut visited = BTreeSet::new();
        while let Some(id) = pending.pop() {
            if !visited.insert(id) {
                continue;
            }
            let previous = self.fact(id).ok_or(RuleError::MissingFact(id))?;
            pending.extend(previous.body().parents.as_slice());
        }
        Ok(visited)
    }

    pub(crate) fn validate_current_ancestry(
        &self,
        fact: &OpenedResourceFact,
        basis: SealBasis<'_>,
    ) -> Result<(), RuleError> {
        if fact.body().domain != basis.domain || fact.body().resource != basis.resource {
            return Err(RuleError::WrongScope);
        }
        if !basis.policies.contains(&fact.body().policy) {
            return Err(RuleError::ClosedPhase);
        }
        let mut pending = fact.body().parents.as_slice().to_vec();
        let mut visited = BTreeSet::new();
        while let Some(id) = pending.pop() {
            if !visited.insert(id) || basis.is_confirmed(&id) {
                continue;
            }
            let previous = self.fact(id).ok_or(RuleError::MissingFact(id))?;
            if !basis.policies.contains(&previous.body().policy) {
                return Err(RuleError::ClosedPhase);
            }
            pending.extend(previous.body().parents.as_slice());
        }
        Ok(())
    }

    /// Only additions and their indexed conflicts are visited. Existing seals
    /// already attest the baseline; body objects need not be downloaded.
    pub(crate) fn validate_seal(
        &self,
        basis: DomainSealBasis<'_>,
        additions: &HistorySealIndex,
    ) -> Result<ValidatedSeal, RuleError> {
        if additions.domain() != basis.domain {
            return Err(RuleError::WrongScope);
        }
        let added: BTreeSet<_> = additions.facts().collect();
        if added.len() != additions.facts().count() {
            return Err(RuleError::NonClosedSeal);
        }
        let mut resources = BTreeMap::new();
        for id in &added {
            let candidate = self.facts.get(id).ok_or(RuleError::MissingFact(*id))?;
            let body = candidate.fact.body();
            if body.domain != basis.domain {
                return Err(RuleError::WrongScope);
            }
            if !additions
                .claims()
                .get(&body.resource)
                .is_some_and(|facts| facts.as_slice().binary_search(id).is_ok())
            {
                return Err(RuleError::WrongScope);
            }
            let resource_basis = basis.for_resource(body.resource);
            let included = |id: &FactId| resource_basis.is_confirmed(id) || added.contains(id);
            if !resource_basis.is_confirmed(id)
                && (candidate.phase != basis.phase || !basis.policies.contains(&body.policy))
            {
                return Err(RuleError::ClosedPhase);
            }
            if body
                .parents
                .as_slice()
                .iter()
                .any(|parent| !included(parent))
            {
                return Err(RuleError::NonClosedSeal);
            }
            if self.genesis[&(body.domain, body.resource)]
                .ids
                .iter()
                .any(|other| *other != candidate.genesis && included(other))
            {
                return Err(RuleError::InvalidResourceMetadata);
            }
            resources.insert(*id, body.resource);
        }
        Ok(ValidatedSeal {
            domain: basis.domain,
            base: basis.policy,
            seal: additions.commitment(),
            resources,
        })
    }
}
