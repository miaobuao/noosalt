use std::collections::{BTreeMap, BTreeSet};

use protocol_types::seal::{HistorySeal, HistorySealIndex, ResourceSealProof};
use protocol_types::{AccessDomainId, CanonicalSet, DomainControlId, FactId, ResourceId};

use super::ResourceHistory;
use crate::RuleError;
use crate::authority::{
    DomainSealBasis, ResourceSealValidationPath, ResourceSealValidationScope, SealBasis,
};

/// Only resource-metadata validation can create this proof, not an administrator signature.
///
/// ```compile_fail
/// use replica_kernel::files::ValidatedSeal;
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

/// Metadata-only validation of one exact resource leaf against a completed
/// baseline. This is neither a confirmation nor an output capability. Empty
/// additions do not mean that the resource or its preceding history is absent.
///
/// ```compile_fail
/// use replica_kernel::files::ValidatedResourceSeal;
/// fn forge() -> ValidatedResourceSeal<'static> {
///     ValidatedResourceSeal {
///         domain: todo!(), resource: todo!(), base: todo!(), additions: todo!()
///     }
/// }
/// ```
#[derive(Debug)]
pub struct ValidatedResourceSeal<'a> {
    domain: AccessDomainId,
    resource: ResourceId,
    base: DomainControlId,
    additions: &'a CanonicalSet<FactId>,
}

impl ValidatedResourceSeal<'_> {
    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn resource(&self) -> ResourceId {
        self.resource
    }

    pub fn base(&self) -> DomainControlId {
        self.base
    }

    pub fn additions(&self) -> &CanonicalSet<FactId> {
        self.additions
    }
}

/// Exact metadata validation across consecutive pending controls, not a
/// confirmation, a reusable SealBasis, or a capability. The completed anchor
/// and each signed step remain distinct; other resources are not validated.
///
/// ```compile_fail
/// use replica_kernel::files::ValidatedResourceSealChain;
/// fn forge() -> ValidatedResourceSealChain<'static> {
///     ValidatedResourceSealChain {
///         domain: todo!(), resource: todo!(), base: todo!(), proofs: todo!()
///     }
/// }
/// ```
#[derive(Debug)]
pub struct ValidatedResourceSealChain<'a> {
    domain: AccessDomainId,
    resource: ResourceId,
    base: DomainControlId,
    through: DomainControlId,
    proofs: &'a [(DomainControlId, ResourceSealProof)],
}

impl ValidatedResourceSealChain<'_> {
    pub fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub fn resource(&self) -> ResourceId {
        self.resource
    }

    pub fn base(&self) -> DomainControlId {
        self.base
    }

    pub fn through(&self) -> DomainControlId {
        self.through
    }

    pub fn proofs(&self) -> &[(DomainControlId, ResourceSealProof)] {
        self.proofs
    }
}

/// Owned, runtime-only result of the same whole-path metadata verifier. Never
/// accepted from callers or persisted as a second confirmation ledger.
pub(crate) struct ValidatedResourcePath {
    domain: AccessDomainId,
    resource: ResourceId,
    base: DomainControlId,
    through: DomainControlId,
    facts: BTreeSet<FactId>,
}

impl ValidatedResourcePath {
    pub(crate) fn domain(&self) -> AccessDomainId {
        self.domain
    }

    pub(crate) fn resource(&self) -> ResourceId {
        self.resource
    }

    pub(crate) fn base(&self) -> DomainControlId {
        self.base
    }

    pub(crate) fn through(&self) -> DomainControlId {
        self.through
    }

    pub(crate) fn contains(&self, id: &FactId) -> bool {
        self.facts.contains(id)
    }
}

impl ResourceHistory {
    /// Only additions and their indexed resource conflicts are visited. The
    /// trusted baseline already attests prior metadata, never body availability.
    pub(crate) fn validate_resource_seal<'a>(
        &self,
        basis: SealBasis<'_>,
        additions: &'a CanonicalSet<FactId>,
    ) -> Result<ValidatedResourceSeal<'a>, RuleError> {
        self.validate_leaf(&basis.validation_scope(), additions, |id| {
            basis.is_confirmed(id)
        })?;
        Ok(ValidatedResourceSeal {
            domain: basis.domain,
            resource: basis.resource,
            base: basis.policy,
            additions,
        })
    }

    pub(crate) fn validate_resource_seal_chain<'a>(
        &self,
        path: ResourceSealValidationPath<'_, 'a>,
    ) -> Result<ValidatedResourceSealChain<'a>, RuleError> {
        let validated = self.validate_resource_path(&path)?;
        Ok(ValidatedResourceSealChain {
            domain: validated.domain,
            resource: validated.resource,
            base: validated.base,
            through: validated.through,
            proofs: path.proofs(),
        })
    }

    pub(crate) fn validate_resource_path(
        &self,
        path: &ResourceSealValidationPath<'_, '_>,
    ) -> Result<ValidatedResourcePath, RuleError> {
        let mut prefix = BTreeSet::new();
        for (scope, additions) in path.leaves() {
            self.validate_leaf(scope, additions, |id| {
                path.anchor().is_confirmed(id) || prefix.contains(id)
            })?;
            // Never make a partially checked leaf the next step's baseline.
            prefix.extend(additions.as_slice().iter().copied());
        }
        Ok(ValidatedResourcePath {
            domain: path.anchor().domain,
            resource: path.anchor().resource,
            base: path.anchor().policy,
            through: path.proofs().last().ok_or(RuleError::NonClosedSeal)?.0,
            facts: prefix,
        })
    }

    pub(crate) fn validate_leaf(
        &self,
        scope: &ResourceSealValidationScope<'_>,
        additions: &CanonicalSet<FactId>,
        previously_validated: impl Fn(&FactId) -> bool,
    ) -> Result<(), RuleError> {
        let included = |id: &FactId| {
            previously_validated(id) || additions.as_slice().binary_search(id).is_ok()
        };
        for id in additions.as_slice() {
            #[cfg(test)]
            self.seal_visits.set(self.seal_visits.get() + 1);
            let candidate = self.facts.get(id).ok_or(RuleError::MissingFact(*id))?;
            let body = candidate.fact.body();
            if body.domain != scope.domain || body.resource != scope.resource {
                return Err(RuleError::WrongScope);
            }
            if !previously_validated(id)
                && (candidate.phase != scope.phase || !scope.policies.contains(&body.policy))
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
        }
        Ok(())
    }

    pub(crate) fn validate_seal(
        &self,
        basis: DomainSealBasis<'_>,
        additions: &HistorySealIndex,
    ) -> Result<ValidatedSeal, RuleError> {
        if additions.domain() != basis.domain {
            return Err(RuleError::WrongScope);
        }
        // Reject duplicate partitions before metadata lookup; this map becomes
        // trusted only after every exact leaf passes the shared validator.
        let mut resources = BTreeMap::new();
        for (resource, facts) in additions.claims() {
            for id in facts.as_slice() {
                if resources.insert(*id, *resource).is_some() {
                    return Err(RuleError::NonClosedSeal);
                }
            }
        }
        for (resource, facts) in additions.claims() {
            self.validate_resource_seal(basis.for_resource(*resource), facts)?;
        }
        Ok(ValidatedSeal {
            domain: basis.domain,
            base: basis.policy,
            seal: additions.commitment(),
            resources,
        })
    }
}

#[cfg(test)]
mod tests;
