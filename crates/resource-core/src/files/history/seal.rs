use std::collections::BTreeMap;

use resource_types::seal::{HistorySeal, HistorySealIndex};
use resource_types::{AccessDomainId, CanonicalSet, DomainControlId, FactId, ResourceId};

use super::ResourceHistory;
use crate::RuleError;
use crate::authority::{DomainSealBasis, SealBasis};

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

/// Metadata-only validation of one exact resource leaf against a completed
/// baseline. This is neither a confirmation nor an output capability. Empty
/// additions do not mean that the resource or its preceding history is absent.
///
/// ```compile_fail
/// use resource_core::files::ValidatedResourceSeal;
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

impl ResourceHistory {
    /// Only additions and their indexed resource conflicts are visited. The
    /// trusted baseline already attests prior metadata, never body availability.
    pub(crate) fn validate_resource_seal<'a>(
        &self,
        basis: SealBasis<'_>,
        additions: &'a CanonicalSet<FactId>,
    ) -> Result<ValidatedResourceSeal<'a>, RuleError> {
        let included =
            |id: &FactId| basis.is_confirmed(id) || additions.as_slice().binary_search(id).is_ok();
        for id in additions.as_slice() {
            #[cfg(test)]
            self.seal_visits.set(self.seal_visits.get() + 1);
            let candidate = self.facts.get(id).ok_or(RuleError::MissingFact(*id))?;
            let body = candidate.fact.body();
            if body.domain != basis.domain || body.resource != basis.resource {
                return Err(RuleError::WrongScope);
            }
            if !basis.is_confirmed(id)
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
        }
        Ok(ValidatedResourceSeal {
            domain: basis.domain,
            resource: basis.resource,
            base: basis.policy,
            additions,
        })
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
