use std::collections::{BTreeMap, BTreeSet};

use protocol_types::{
    AccessDomainId, CanonicalSet, DomainControlId, EntryId, FactId, ResourceId, ResourceRef,
    ResourceWritePolicy, UserId,
};

use crate::RuleError;
use crate::authority::{Role, WriterAuthorization};
use crate::lifetime::{Lifetime, Revision};

use super::directory::EntryLineage;
use super::{
    DirectoryChange, LogFact, OpenedResourceFact, ResourceHistoryBasis, ResourceMetadata,
    SettledEpoch,
};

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
pub(super) struct LinearChainIndex {
    pub linear_tip: Option<FactId>,
    pub order: Vec<FactId>,
    pub policies: BTreeSet<DomainControlId>,
}

pub(super) struct AncestryCache {
    pub epoch: SettledEpoch,
    pub verified: BTreeSet<FactId>,
}

#[derive(Default)]
pub(crate) struct ResourceHistory {
    pub(super) facts: BTreeMap<FactId, ValidatedResourceFact>,
    pub(super) genesis: BTreeMap<(AccessDomainId, ResourceId), GenesisBindings>,
    pub(super) resources: BTreeMap<(AccessDomainId, ResourceId), BTreeSet<FactId>>,
    pub(super) dir_index: BTreeMap<(AccessDomainId, ResourceId), DirectoryFastIndex>,
    pub(super) linear_index: BTreeMap<(AccessDomainId, ResourceId), LinearChainIndex>,
    pub(super) ancestry_cache: BTreeMap<(AccessDomainId, ResourceId), AncestryCache>,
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
            genesis.ok_or(RuleError::InvalidResourceMetadata)?
        };
        let entry = self.validate_directory(fact, genesis)?;
        self.validate_log(fact, genesis)?;
        let has_valid_write_grant = authorization.has_valid_write_grant(body)?;
        self.authorize_fact_role(
            fact,
            genesis,
            entry,
            authorization.role,
            &|policy| authorization.in_write_group(policy),
            has_valid_write_grant,
        )?;
        Ok(ValidatedResourceFact {
            fact: fact.clone(),
            phase: authorization.phase,
            genesis,
            entry,
        })
    }

    pub(crate) fn validated_genesis_policy(
        &self,
        validated: &ValidatedResourceFact,
    ) -> Result<ResourceWritePolicy, RuleError> {
        let body = validated.fact.body();
        if body.is_genesis() {
            body.genesis_write_policy()
                .ok_or(RuleError::InvalidResourceMetadata)
        } else {
            self.facts
                .get(&validated.genesis)
                .ok_or(RuleError::MissingFact(validated.genesis))?
                .fact
                .body()
                .genesis_write_policy()
                .ok_or(RuleError::InvalidResourceMetadata)
        }
    }

    pub(crate) fn authorize_validated_role(
        &self,
        validated: &ValidatedResourceFact,
        writer_role: Role,
        in_write_group: &dyn Fn(ResourceWritePolicy) -> bool,
        has_valid_write_grant: bool,
    ) -> Result<(), RuleError> {
        self.authorize_fact_role(
            &validated.fact,
            validated.genesis,
            validated.entry,
            writer_role,
            in_write_group,
            has_valid_write_grant,
        )
    }

    pub(crate) fn authorize_fact_role(
        &self,
        fact: &OpenedResourceFact,
        genesis: FactId,
        entry: Option<EntryLineage>,
        writer_role: Role,
        in_write_group: &dyn Fn(ResourceWritePolicy) -> bool,
        has_valid_write_grant: bool,
    ) -> Result<(), RuleError> {
        let body = fact.body();
        self.authorize_metadata_write(
            body.is_genesis(),
            &body.metadata,
            body.author.subject.user,
            writer_role,
            Some(genesis),
            entry,
            in_write_group,
            has_valid_write_grant,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub(crate) fn authorize_metadata_write(
        &self,
        is_genesis: bool,
        metadata: &ResourceMetadata,
        writer: UserId,
        writer_role: Role,
        genesis: Option<FactId>,
        entry: Option<EntryLineage>,
        in_write_group: &dyn Fn(ResourceWritePolicy) -> bool,
        has_valid_write_grant: bool,
    ) -> Result<(), RuleError> {
        let effective_grant = has_valid_write_grant
            && !matches!(
                metadata,
                ResourceMetadata::Directory(DirectoryChange::InitializeSpace { .. })
            );
        if !effective_grant && !writer_role.can_edit() {
            return Err(RuleError::NotAuthorized);
        }
        if is_genesis {
            let write_policy = match metadata {
                ResourceMetadata::File(file) => {
                    if file.adopted_from.is_some() {
                        return Err(RuleError::InvalidResourceMetadata);
                    }
                    file.write_policy
                        .ok_or(RuleError::InvalidResourceMetadata)?
                }
                ResourceMetadata::Directory(
                    DirectoryChange::Initialize { write_policy }
                    | DirectoryChange::InitializeSpace { write_policy, .. },
                )
                | ResourceMetadata::AppendLog(LogFact::Initialize { write_policy }) => {
                    *write_policy
                }
                ResourceMetadata::Directory(_) => {
                    return Err(RuleError::InvalidDirectoryMetadata);
                }
                ResourceMetadata::AppendLog(_) => {
                    return Err(RuleError::InvalidResourceMetadata);
                }
            };
            if !effective_grant {
                match write_policy {
                    ResourceWritePolicy::ManagersOnly => {
                        if !writer_role.is_manager_or_owner() {
                            return Err(RuleError::NotAuthorized);
                        }
                    }
                    ResourceWritePolicy::Group(_) => {
                        if !in_write_group(write_policy) && !writer_role.is_manager_or_owner() {
                            return Err(RuleError::NotAuthorized);
                        }
                    }
                    ResourceWritePolicy::AuthorOnly | ResourceWritePolicy::DomainEditors => {}
                }
            }
            return Ok(());
        }

        let genesis_id = genesis.ok_or(RuleError::InvalidResourceMetadata)?;
        let genesis_body = self
            .facts
            .get(&genesis_id)
            .ok_or(RuleError::MissingFact(genesis_id))?
            .fact
            .body();
        let genesis_policy = genesis_body
            .genesis_write_policy()
            .ok_or(RuleError::InvalidResourceMetadata)?;
        let genesis_creator = genesis_body.author.subject.user;

        match metadata {
            ResourceMetadata::File(file) => {
                if file.write_policy.is_some() {
                    return Err(RuleError::InvalidResourceMetadata);
                }
                authorize_write_target(
                    genesis_policy,
                    genesis_creator,
                    writer,
                    writer_role,
                    in_write_group(genesis_policy),
                    effective_grant,
                )
            }
            ResourceMetadata::Directory(change) => match change {
                DirectoryChange::Create { .. } => {
                    if effective_grant {
                        return Ok(());
                    }
                    if !writer_role.can_edit() {
                        return Err(RuleError::NotAuthorized);
                    }
                    match genesis_policy {
                        ResourceWritePolicy::ManagersOnly if !writer_role.is_manager_or_owner() => {
                            Err(RuleError::NotAuthorized)
                        }
                        ResourceWritePolicy::Group(_)
                            if !in_write_group(genesis_policy)
                                && !writer_role.is_manager_or_owner() =>
                        {
                            Err(RuleError::NotAuthorized)
                        }
                        _ => Ok(()),
                    }
                }
                DirectoryChange::Rename { .. } | DirectoryChange::Remove { .. } => {
                    let origin = entry.ok_or(RuleError::InvalidDirectoryMetadata)?;
                    authorize_write_target(
                        genesis_policy,
                        origin.creator,
                        writer,
                        writer_role,
                        in_write_group(genesis_policy),
                        effective_grant,
                    )
                }
                DirectoryChange::RenameSpace { .. } => authorize_write_target(
                    genesis_policy,
                    genesis_creator,
                    writer,
                    writer_role,
                    in_write_group(genesis_policy),
                    effective_grant,
                ),
                DirectoryChange::Initialize { .. } | DirectoryChange::InitializeSpace { .. } => {
                    Err(RuleError::InvalidDirectoryMetadata)
                }
            },
            ResourceMetadata::AppendLog(log_fact) => match log_fact {
                LogFact::AppendSegment(_) => authorize_write_target(
                    genesis_policy,
                    genesis_creator,
                    writer,
                    writer_role,
                    in_write_group(genesis_policy),
                    effective_grant,
                ),
                LogFact::Initialize { .. } => Err(RuleError::InvalidResourceMetadata),
            },
        }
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
        {
            let key = (body.domain, body.resource);
            match self.linear_index.entry(key) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    if body.is_genesis() {
                        slot.insert(LinearChainIndex {
                            linear_tip: Some(id),
                            order: vec![id],
                            policies: BTreeSet::from([body.policy]),
                        });
                    } else {
                        slot.insert(LinearChainIndex::default());
                    }
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    let idx = slot.get_mut();
                    if body.parents.as_slice().len() == 1
                        && idx.linear_tip == Some(body.parents.as_slice()[0])
                    {
                        idx.linear_tip = Some(id);
                        idx.order.push(id);
                        idx.policies.insert(body.policy);
                    } else {
                        idx.linear_tip = None;
                        idx.order.clear();
                        idx.policies.clear();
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

    pub(crate) fn mark_ancestry_verified(
        &mut self,
        domain: AccessDomainId,
        resource: ResourceId,
        epoch: SettledEpoch,
        id: FactId,
    ) {
        match self.ancestry_cache.entry((domain, resource)) {
            std::collections::btree_map::Entry::Vacant(slot) => {
                slot.insert(AncestryCache {
                    epoch,
                    verified: BTreeSet::from([id]),
                });
            }
            std::collections::btree_map::Entry::Occupied(mut slot) => {
                let entry = slot.get_mut();
                if entry.epoch != epoch {
                    entry.epoch = epoch;
                    entry.verified.clear();
                }
                entry.verified.insert(id);
            }
        }
    }

    pub(super) fn is_ancestry_cached(&self, basis: &ResourceHistoryBasis<'_>, id: &FactId) -> bool {
        basis.settled_epoch.is_some_and(|epoch| {
            self.ancestry_cache
                .get(&(basis.domain, basis.resource))
                .is_some_and(|cache| cache.epoch == epoch && cache.verified.contains(id))
        })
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
            if !visited.insert(id) || basis.is_verified(&id) || self.is_ancestry_cached(&basis, &id)
            {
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

pub(crate) fn authorize_write_target(
    policy: ResourceWritePolicy,
    owner_or_creator: UserId,
    writer: UserId,
    writer_role: Role,
    in_group: bool,
    has_valid_write_grant: bool,
) -> Result<(), RuleError> {
    if has_valid_write_grant {
        return Ok(());
    }
    if !writer_role.can_edit() {
        return Err(RuleError::NotAuthorized);
    }
    match policy {
        ResourceWritePolicy::ManagersOnly => {
            if !writer_role.is_manager_or_owner() {
                return Err(RuleError::NotAuthorized);
            }
        }
        ResourceWritePolicy::AuthorOnly => {
            if writer != owner_or_creator && !writer_role.is_manager_or_owner() {
                return Err(RuleError::NotAuthorized);
            }
        }
        ResourceWritePolicy::DomainEditors => {}
        ResourceWritePolicy::Group(_) => {
            if !in_group && !writer_role.is_manager_or_owner() {
                return Err(RuleError::NotAuthorized);
            }
        }
    }
    Ok(())
}
