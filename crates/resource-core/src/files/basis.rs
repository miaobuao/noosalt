use resource_types::{AccessDomainId, DomainControlId, FactId, ResourceId};
use std::collections::BTreeSet;

use crate::RuleError;
use crate::authority::{ResourceSealValidationScope, SealBasis};

use super::ValidatedResourcePath;

/// One eligibility rule for settled and per-call verified resource history.
/// The public SealBasis still represents completed controls only.
pub(crate) struct ResourceHistoryBasis<'a> {
    pub(super) domain: AccessDomainId,
    pub(super) resource: ResourceId,
    pub(super) phase: u64,
    pub(super) policies: &'a BTreeSet<DomainControlId>,
    anchor: SealBasis<'a>,
    path: Option<&'a ValidatedResourcePath>,
}

impl<'a> From<SealBasis<'a>> for ResourceHistoryBasis<'a> {
    fn from(anchor: SealBasis<'a>) -> Self {
        Self {
            domain: anchor.domain,
            resource: anchor.resource,
            phase: anchor.phase,
            policies: anchor.policies,
            anchor,
            path: None,
        }
    }
}

impl<'a> ResourceHistoryBasis<'a> {
    pub(crate) fn with_path(
        anchor: SealBasis<'a>,
        tip: ResourceSealValidationScope<'a>,
        path: &'a ValidatedResourcePath,
    ) -> Result<Self, RuleError> {
        if anchor.domain != tip.domain
            || anchor.resource != tip.resource
            || path.domain() != tip.domain
            || path.resource() != tip.resource
            || path.base() != anchor.policy
        {
            return Err(RuleError::WrongScope);
        }
        Ok(Self {
            domain: tip.domain,
            resource: tip.resource,
            phase: tip.phase,
            policies: tip.policies,
            anchor,
            path: Some(path),
        })
    }

    pub(super) fn is_verified(&self, id: &FactId) -> bool {
        self.anchor.is_confirmed(id) || self.path.is_some_and(|path| path.contains(id))
    }
}
