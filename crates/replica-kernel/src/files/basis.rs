use protocol_types::{AccessDomainId, DomainControlId, FactId, ResourceId};

use crate::authority::{ResourceSealValidationScope, SealBasis};
use crate::persistent_map::PersistentSet;
use crate::{RuleError, Subject};

use super::ValidatedResourcePath;

/// One eligibility rule for settled and per-call verified resource history.
/// The public SealBasis still represents completed controls only. The kernel
/// supplies current author lookup; Files never owns or rebuilds identities.
pub(crate) struct ResourceHistoryBasis<'a> {
    pub(super) domain: AccessDomainId,
    pub(super) resource: ResourceId,
    pub(super) phase: u64,
    pub(super) policies: &'a PersistentSet<DomainControlId>,
    anchor: SealBasis<'a>,
    path: Option<&'a ValidatedResourcePath>,
    current_author: &'a dyn Fn(Subject) -> bool,
}

impl<'a> ResourceHistoryBasis<'a> {
    pub(crate) fn settled(
        anchor: SealBasis<'a>,
        current_author: &'a dyn Fn(Subject) -> bool,
    ) -> Self {
        Self {
            domain: anchor.domain,
            resource: anchor.resource,
            phase: anchor.phase,
            policies: anchor.policies,
            anchor,
            path: None,
            current_author,
        }
    }

    pub(crate) fn with_path(
        anchor: SealBasis<'a>,
        tip: ResourceSealValidationScope<'a>,
        path: &'a ValidatedResourcePath,
        current_author: &'a dyn Fn(Subject) -> bool,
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
            current_author,
        })
    }

    pub(super) fn is_verified(&self, id: &FactId) -> bool {
        self.anchor.is_confirmed(id) || self.path.is_some_and(|path| path.contains(id))
    }

    pub(super) fn author_is_current(&self, author: Subject) -> bool {
        (self.current_author)(author)
    }
}
