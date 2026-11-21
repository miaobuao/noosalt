use std::collections::{BTreeMap, BTreeSet};

use protocol_types::{AccessDomainId, CanonicalSet, EntryId, FactId, ResourceId, ResourceRef};

use crate::RuleError;
use crate::authority::WriterAuthorization;
use crate::lifetime::{Lifetime, Revision};

use super::directory::EntryLineage;
use super::{DirectoryChange, OpenedResourceFact, ResourceHistoryBasis, ResourceMetadata};

mod seal;
pub(crate) use seal::ValidatedResourcePath;
pub use seal::{ValidatedResourceSeal, ValidatedResourceSealChain, ValidatedSeal};
mod bindings;
use bindings::MissingBindings;
pub(crate) use bindings::ResourceBinding;

#[cfg(test)]
pub(super) mod test_support;

#[derive(Clone)]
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

#[derive(Default)]
pub(super) struct DirectoryFastIndex {
    pub linear_tip: Option<FactId>,
    pub chain_facts: BTreeSet<FactId>,
    pub created_entries: BTreeSet<EntryId>,
    pub consumed_observed: BTreeSet<FactId>,
}

#[derive(Default)]
pub(crate) struct ResourceHistory {
    pub(super) facts: BTreeMap<FactId, ValidatedResourceFact>,
    pub(super) genesis: BTreeMap<(AccessDomainId, ResourceId), GenesisBindings>,
    pub(super) resources: BTreeMap<(AccessDomainId, ResourceId), BTreeSet<FactId>>,
    pub(super) dir_index: BTreeMap<(AccessDomainId, ResourceId), DirectoryFastIndex>,
    space_roots: BTreeMap<AccessDomainId, ResourceId>,
    missing_bindings: MissingBindings,
    #[cfg(test)]
    pub(super) eligibility_visits: std::cell::Cell<usize>,
    #[cfg(test)]
    seal_visits: std::cell::Cell<usize>,
}

pub(super) struct GenesisBindings {
    pub ids: BTreeSet<FactId>,
    /// Runtime invalidation only, not a winner or an authorization proof.
    pub lifetime: Lifetime,
    /// Any newly retained fact, independent of fixed-set qualification.
    pub changed: Lifetime,
}

impl ResourceHistory {
    pub(crate) fn fact_count(&self) -> u64 {
        self.facts.len() as u64
    }

    pub(crate) fn contains_resource(&self, domain: AccessDomainId, resource: ResourceId) -> bool {
        self.resources.contains_key(&(domain, resource))
    }

    pub(crate) fn space_root(&self, domain: AccessDomainId) -> Option<ResourceId> {
        self.space_roots.get(&domain).copied()
    }

    pub(crate) fn domain_resources(&self, domain: AccessDomainId) -> Vec<ResourceId> {
        self.domain_resources_after(domain, None).collect()
    }

    pub(crate) fn domain_resources_after(
        &self,
        domain: AccessDomainId,
        after: Option<ResourceId>,
    ) -> impl Iterator<Item = ResourceId> + '_ {
        let lower = match after {
            Some(prev) => std::ops::Bound::Excluded((domain, prev)),
            None => std::ops::Bound::Included((domain, ResourceId::from_bytes([0; 32]))),
        };
        let upper = std::ops::Bound::Included((domain, ResourceId::from_bytes([0xff; 32])));
        self.resources
            .range((lower, upper))
            .map(|((_, resource), _)| *resource)
    }

    pub(crate) fn resource_kind(
        &self,
        domain: AccessDomainId,
        resource: ResourceId,
    ) -> Option<protocol_types::ResourceKind> {
        self.resources
            .get(&(domain, resource))
            .and_then(|ids| ids.iter().next())
            .and_then(|id| self.facts.get(id))
            .map(|validated| validated.fact.body().metadata.kind())
    }

    pub(crate) fn domain_validated_facts(
        &self,
        domain: AccessDomainId,
    ) -> Vec<ValidatedResourceFact> {
        let mut out = Vec::new();
        for (_, ids) in self.resources.range(
            (domain, ResourceId::from_bytes([0; 32]))
                ..=(domain, ResourceId::from_bytes([0xff; 32])),
        ) {
            for id in ids {
                if let Some(validated) = self.facts.get(id) {
                    out.push(validated.clone());
                }
            }
        }
        out
    }

    pub(crate) fn fact(&self, id: FactId) -> Option<&OpenedResourceFact> {
        self.facts.get(&id).map(|fact| &fact.fact)
    }

    pub(crate) fn binding_revision(
        &self,
        domain: AccessDomainId,
        resource: ResourceId,
    ) -> Option<&Revision> {
        self.genesis
            .get(&(domain, resource))
            .map(|bindings| bindings.lifetime.revision())
    }

    pub(crate) fn observe_binding(&self, target: ResourceRef) -> ResourceBinding {
        self.binding_revision(target.domain, target.resource)
            .map(|revision| ResourceBinding::Present(revision.clone()))
            .unwrap_or_else(|| self.missing_bindings.observe(target))
    }

    pub(crate) fn observe_metadata(&self, target: ResourceRef) -> ResourceBinding {
        self.genesis
            .get(&(target.domain, target.resource))
            .map(|bindings| ResourceBinding::Present(bindings.changed.revision().clone()))
            .unwrap_or_else(|| self.missing_bindings.observe(target))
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
        let entry = self.validate_directory(fact, genesis)?;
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
        let previous_change = self
            .genesis
            .get_mut(&(body.domain, body.resource))
            .map(|bindings| std::mem::take(&mut bindings.changed));
        let new_binding = body.is_genesis().then_some(ResourceRef {
            domain: body.domain,
            resource: body.resource,
        });
        if matches!(
            body.metadata,
            ResourceMetadata::Directory(DirectoryChange::InitializeSpace { .. })
        ) {
            self.space_roots.insert(body.domain, body.resource);
        }
        if body.is_genesis() {
            self.genesis
                .entry((body.domain, body.resource))
                .and_modify(|bindings| {
                    bindings.ids.insert(id);
                    bindings.lifetime = Lifetime::default();
                })
                .or_insert_with(|| GenesisBindings {
                    ids: BTreeSet::from([id]),
                    lifetime: Lifetime::default(),
                    changed: Lifetime::default(),
                });
        }
        if let ResourceMetadata::Directory(change) = &body.metadata {
            let key = (body.domain, body.resource);
            match self.dir_index.entry(key) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    if body.is_genesis() {
                        slot.insert(DirectoryFastIndex {
                            linear_tip: Some(id),
                            chain_facts: BTreeSet::from([id]),
                            created_entries: BTreeSet::new(),
                            consumed_observed: BTreeSet::new(),
                        });
                    } else {
                        slot.insert(DirectoryFastIndex::default());
                    }
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    let idx = slot.get_mut();
                    if body.parents.as_slice().len() == 1
                        && idx.linear_tip == Some(body.parents.as_slice()[0])
                    {
                        idx.linear_tip = Some(id);
                        idx.chain_facts.insert(id);
                        if let DirectoryChange::Create { entry, .. } = change {
                            idx.created_entries.insert(*entry);
                        }
                        idx.consumed_observed
                            .extend(change.observed().iter().copied());
                    } else {
                        idx.linear_tip = None;
                        idx.chain_facts.clear();
                        idx.created_entries.clear();
                        idx.consumed_observed.clear();
                    }
                }
            }
        }
        self.resources
            .entry((body.domain, body.resource))
            .or_default()
            .insert(id);
        self.facts.insert(id, validated);
        // Wake only after both the resource index and original are visible.
        drop(previous_change);
        if let Some(target) = new_binding {
            self.missing_bindings.retained(target);
        }
    }

    pub(crate) fn causal_past(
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
        basis: ResourceHistoryBasis<'_>,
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
            if !visited.insert(id) || basis.is_verified(&id) {
                continue;
            }
            let previous = self.fact(id).ok_or(RuleError::MissingFact(id))?;
            if !self.eligible(&id, &basis) {
                return Err(RuleError::ClosedPhase);
            }
            pending.extend(previous.body().parents.as_slice());
        }
        Ok(())
    }
}
