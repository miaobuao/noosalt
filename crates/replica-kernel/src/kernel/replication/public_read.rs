use std::collections::BTreeSet;

use protocol_crypto::DomainIndexKey;
use protocol_types::seal::{HistorySealIndex, ResourceSealProof};
use protocol_types::{
    AccessDomainId, CanonicalSet, DomainControlId, DomainVisibility, FactId, ProtocolProfileId,
    ResourceId, ResourceKind, ResourceRef, UserControlId, UserId,
};

use crate::authority::Authority;
use crate::files::{
    FileContentRef, ResourceHistoryBasis, ResourceMetadata, SignedResourceFact,
    ValidatedResourcePath,
};
use crate::replication::{DisclosedResourceEntry, ReplicaDomainCatalogResponse};
use crate::{Kernel, RuleError};

impl Kernel {
    /// Check that `Kernel` is unlocked and `domain` exists as a valid, non-forked
    /// `DomainVisibility::PublicRead` authority. Unknown or `PrivateEncrypted`
    /// domains share `RuleError::NotAuthorized` to prevent existence oracles.
    pub fn check_public_read_domain(
        &self,
        domain: AccessDomainId,
    ) -> Result<&Authority, RuleError> {
        self.check_local_session(self.instance, self.lock_generation)?;
        let authority = self.domains.get(&domain).ok_or(RuleError::NotAuthorized)?;
        if authority.visibility() != DomainVisibility::PublicRead {
            return Err(RuleError::NotAuthorized);
        }
        let _ = authority.qualified_head()?;
        Ok(authority)
    }

    pub fn public_read_domain_control_head(
        &self,
        domain: AccessDomainId,
    ) -> Result<DomainControlId, RuleError> {
        let authority = self.check_public_read_domain(domain)?;
        Ok(authority.qualified_head()?.control())
    }

    pub fn public_read_profile(
        &self,
        domain: AccessDomainId,
    ) -> Result<ProtocolProfileId, RuleError> {
        Ok(self
            .check_public_read_domain(domain)?
            .key_source()?
            .binding()
            .context
            .profile)
    }

    pub fn check_public_read_domain_control(
        &self,
        domain: AccessDomainId,
        control: DomainControlId,
    ) -> Result<(), RuleError> {
        let authority = self.check_public_read_domain(domain)?;
        if !authority.has_control(control) {
            return Err(RuleError::NotAuthorized);
        }
        Ok(())
    }

    pub fn public_read_domain_user_heads(
        &self,
        domain: AccessDomainId,
        user: UserId,
    ) -> Result<CanonicalSet<UserControlId>, RuleError> {
        let authority = self.check_public_read_domain(domain)?;
        if !authority.has_participant(user) {
            return Err(RuleError::NotAuthorized);
        }
        Ok(self.identity(user)?.heads())
    }

    pub fn check_public_read_domain_user_control(
        &self,
        domain: AccessDomainId,
        user: UserId,
        control: UserControlId,
    ) -> Result<(), RuleError> {
        let authority = self.check_public_read_domain(domain)?;
        if !authority.has_participant(user) || !self.identity(user)?.has_control(control) {
            return Err(RuleError::NotAuthorized);
        }
        Ok(())
    }

    pub fn check_public_read_domain_seal_control(
        &self,
        domain: AccessDomainId,
        control: DomainControlId,
    ) -> Result<(), RuleError> {
        let authority = self.check_public_read_domain(domain)?;
        if !authority.has_control(control) || !authority.is_control_ready(control)? {
            return Err(RuleError::NotAuthorized);
        }
        Ok(())
    }

    pub fn check_public_read_domain_seal_index(
        &self,
        domain: AccessDomainId,
        control: DomainControlId,
        index: &HistorySealIndex,
    ) -> Result<(), RuleError> {
        self.check_public_read_domain_seal_control(domain, control)?;
        if index.domain() != domain {
            return Err(RuleError::WrongScope);
        }
        let authority = self.authority(domain)?;
        for (resource, facts) in index.claims() {
            for &id in facts.as_slice() {
                let fact = self.files.fact(id).ok_or(RuleError::NotAuthorized)?;
                if fact.body().domain != domain || fact.body().resource != *resource {
                    return Err(RuleError::WrongScope);
                }
                authority.can_disclose_public_read_source(fact.body().policy)?;
            }
        }
        Ok(())
    }

    pub fn public_read_domain_seal_fact(
        &self,
        domain: AccessDomainId,
        control: DomainControlId,
        index: &HistorySealIndex,
        fact_id: FactId,
    ) -> Result<&SignedResourceFact, RuleError> {
        self.check_public_read_domain_seal_index(domain, control, index)?;
        if !index.facts().any(|id| id == fact_id) {
            return Err(RuleError::NotAuthorized);
        }
        Ok(self
            .files
            .fact(fact_id)
            .ok_or(RuleError::NotAuthorized)?
            .original())
    }

    fn public_read_path(
        &self,
        authority: &Authority,
        resource: ResourceId,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<Option<ValidatedResourcePath>, RuleError> {
        if let Some((tip, _)) = proofs.last() {
            if *tip != authority.qualified_head()?.control() {
                return Err(RuleError::StaleGeneration);
            }
            let path = authority.resource_seal_validation_path(resource, proofs)?;
            Ok(Some(self.files.validate_resource_path(&path)?))
        } else {
            Ok(None)
        }
    }

    fn public_read_history_with_basis<'a>(
        &self,
        authority: &'a Authority,
        resource: ResourceId,
        expected_kind: Option<ResourceKind>,
        path: &'a Option<ValidatedResourcePath>,
    ) -> Result<Option<(ResourceKind, Vec<FactId>)>, RuleError> {
        let current_author = |subject| self.current_subject(subject).is_ok();
        let make_basis = || -> Result<ResourceHistoryBasis<'_>, RuleError> {
            match path {
                Some(validated) => {
                    let head = authority.qualified_head()?;
                    ResourceHistoryBasis::with_path(
                        authority.seal_basis(validated.base(), resource)?,
                        head.resource_scope(resource),
                        validated,
                        &current_author,
                    )
                }
                None => Ok(ResourceHistoryBasis::settled(
                    authority.seal_basis(authority.current_control()?, resource)?,
                    &current_author,
                )),
            }
        };
        let Some((_, actual_kind)) = self.files.eligible_genesis_kind(resource, &make_basis()?)?
        else {
            return Ok(None);
        };
        if expected_kind.is_some_and(|kind| actual_kind != kind) {
            return Err(RuleError::WrongResourceKind);
        }
        let history = self
            .files
            .ordered_history(resource, actual_kind, make_basis()?)?;
        let mut last_policy = None;
        for id in &history {
            let policy = self
                .files
                .fact(*id)
                .ok_or(RuleError::MissingFact(*id))?
                .body()
                .policy;
            if last_policy == Some(policy) {
                continue;
            }
            authority.can_disclose_public_read_source(policy)?;
            last_policy = Some(policy);
        }
        Ok(Some((actual_kind, history)))
    }

    pub fn public_read_domain_catalog_page(
        &self,
        domain: AccessDomainId,
        after: Option<ResourceId>,
        limit: usize,
        proofs_for: &impl Fn(ResourceId) -> Vec<(DomainControlId, ResourceSealProof)>,
    ) -> Result<ReplicaDomainCatalogResponse, RuleError> {
        let authority = self.check_public_read_domain(domain)?;
        if limit == 0 {
            return Err(RuleError::InvalidChange);
        }
        let mut resources = Vec::new();
        let mut has_more = false;
        for resource in self.files.domain_resources_after(domain, after) {
            let proofs = proofs_for(resource);
            let Ok(path) = self.public_read_path(authority, resource, &proofs) else {
                continue;
            };
            let Ok(Some((kind, history))) =
                self.public_read_history_with_basis(authority, resource, None, &path)
            else {
                continue;
            };
            if history.is_empty() {
                continue;
            }
            if resources.len() == limit {
                has_more = true;
                break;
            }
            resources.push(DisclosedResourceEntry { resource, kind });
        }
        Ok(ReplicaDomainCatalogResponse {
            resources,
            has_more,
        })
    }

    pub fn public_read_resource_inventory(
        &self,
        target: ResourceRef,
        kind: ResourceKind,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<CanonicalSet<FactId>, RuleError> {
        let authority = self.check_public_read_domain(target.domain)?;
        let path = self.public_read_path(authority, target.resource, proofs)?;
        let Some((_, history)) =
            self.public_read_history_with_basis(authority, target.resource, Some(kind), &path)?
        else {
            return Err(RuleError::NotAuthorized);
        };
        Ok(CanonicalSet::new(history))
    }

    pub fn public_read_resource_fact(
        &self,
        target: ResourceRef,
        fact_id: FactId,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<&SignedResourceFact, RuleError> {
        let authority = self.check_public_read_domain(target.domain)?;
        let candidate = self.files.fact(fact_id).ok_or(RuleError::NotAuthorized)?;
        if candidate.body().domain != target.domain || candidate.body().resource != target.resource
        {
            return Err(RuleError::NotAuthorized);
        }
        let path = self.public_read_path(authority, target.resource, proofs)?;
        let current_author = |subject| self.current_subject(subject).is_ok();
        let basis = match &path {
            Some(validated) => ResourceHistoryBasis::with_path(
                authority.seal_basis(validated.base(), target.resource)?,
                authority.qualified_head()?.resource_scope(target.resource),
                validated,
                &current_author,
            )?,
            None => ResourceHistoryBasis::settled(
                authority.seal_basis(authority.current_control()?, target.resource)?,
                &current_author,
            ),
        };
        let fact = self
            .files
            .qualify_resource_fact(fact_id, &basis)
            .map_err(|_| RuleError::NotAuthorized)?;
        authority.can_disclose_public_read_source(fact.body().policy)?;
        Ok(fact.original())
    }

    pub fn public_read_file_content(
        &self,
        target: ResourceRef,
        version: FactId,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<&FileContentRef, RuleError> {
        let _ = self.public_read_resource_fact(target, version, proofs)?;
        let fact = self.files.fact(version).ok_or(RuleError::NotAuthorized)?;
        let ResourceMetadata::File(file) = &fact.body().metadata else {
            return Err(RuleError::WrongResourceKind);
        };
        Ok(&file.content)
    }

    pub fn public_read_domain_index_key(
        &self,
        domain: AccessDomainId,
    ) -> Result<DomainIndexKey, RuleError> {
        let authority = self.check_public_read_domain(domain)?;
        let source = authority.key_source()?;
        let material = source
            .distribution
            .public_read_material()
            .ok_or(RuleError::NotAuthorized)?;
        let index = DomainIndexKey::from_bytes(domain, material.index_key);
        self.check_domain_index_key(domain, &index)?;
        Ok(index)
    }

    /// Collect all disclosed signed resource facts for a `PublicRead` domain
    /// in causal (parent-before-child) order so an offline mirror can validate
    /// and retain the complete disclosed state.
    pub fn public_read_all_disclosed_facts(
        &self,
        domain: AccessDomainId,
        proofs_for: &impl Fn(ResourceId) -> Vec<(DomainControlId, ResourceSealProof)>,
    ) -> Result<Vec<SignedResourceFact>, RuleError> {
        let authority = self.check_public_read_domain(domain)?;
        let mut all_ids = BTreeSet::new();
        for resource in self.files.domain_resources(domain) {
            let proofs = proofs_for(resource);
            let path = self.public_read_path(authority, resource, &proofs)?;
            if let Some((_, history)) =
                self.public_read_history_with_basis(authority, resource, None, &path)?
            {
                let causal = self.files.causal_past(&CanonicalSet::new(history))?;
                all_ids.extend(causal);
            }
        }
        let mut visited = BTreeSet::new();
        let mut ordered = Vec::with_capacity(all_ids.len());
        fn push_causal(
            kernel: &Kernel,
            authority: &Authority,
            id: FactId,
            visited: &mut BTreeSet<FactId>,
            ordered: &mut Vec<SignedResourceFact>,
        ) -> Result<(), RuleError> {
            if !visited.insert(id) {
                return Ok(());
            }
            let fact = kernel.files.fact(id).ok_or(RuleError::MissingFact(id))?;
            authority.can_disclose_public_read_source(fact.body().policy)?;
            for parent in fact.body().parents.as_slice() {
                push_causal(kernel, authority, *parent, visited, ordered)?;
            }
            ordered.push(fact.original().clone());
            Ok(())
        }
        for id in all_ids {
            push_causal(self, authority, id, &mut visited, &mut ordered)?;
        }
        Ok(ordered)
    }
}
