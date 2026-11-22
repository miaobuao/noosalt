use std::sync::LazyLock;

use protocol_types::{
    AccessDomainId, DomainControlId, FactId, GroupId, ResourceId, ResourceWritePolicy, UserId,
};

use crate::authority::{DomainGroupState, ResourceSealValidationScope, SealBasis};
use crate::persistent_map::{PersistentMap, PersistentSet};
use crate::{RuleError, Subject};

use super::ValidatedResourcePath;

static EMPTY_GROUPS: LazyLock<PersistentMap<GroupId, DomainGroupState>> =
    LazyLock::new(PersistentMap::new);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct SettledEpoch {
    pub control: DomainControlId,
    pub authority_generation: u64,
    pub identities_epoch: u64,
}

/// One eligibility rule for settled and per-call verified resource history.
/// The public SealBasis still represents completed controls only. The kernel
/// supplies current author lookup; Files never owns or rebuilds identities.
pub(crate) struct ResourceHistoryBasis<'a> {
    pub(super) domain: AccessDomainId,
    pub(super) resource: ResourceId,
    pub(super) phase: u64,
    pub(super) policies: &'a PersistentSet<DomainControlId>,
    groups: &'a PersistentMap<GroupId, DomainGroupState>,
    anchor: SealBasis<'a>,
    path: Option<&'a ValidatedResourcePath>,
    pub(super) settled_epoch: Option<SettledEpoch>,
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
            groups: anchor.groups,
            anchor,
            path: None,
            settled_epoch: None,
            current_author,
        }
    }

    pub(crate) fn settled_with_epoch(
        anchor: SealBasis<'a>,
        epoch: SettledEpoch,
        current_author: &'a dyn Fn(Subject) -> bool,
    ) -> Self {
        Self {
            domain: anchor.domain,
            resource: anchor.resource,
            phase: anchor.phase,
            policies: anchor.policies,
            groups: anchor.groups,
            anchor,
            path: None,
            settled_epoch: Some(epoch),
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
            groups: &EMPTY_GROUPS,
            anchor,
            path: Some(path),
            settled_epoch: None,
            current_author,
        })
    }

    pub(super) fn groups(&self) -> &'a PersistentMap<GroupId, DomainGroupState> {
        self.groups
    }

    pub(super) fn group_contains(
        groups: &PersistentMap<GroupId, DomainGroupState>,
        user: UserId,
        policy: ResourceWritePolicy,
    ) -> bool {
        match policy {
            ResourceWritePolicy::Group(group) => groups
                .get(&group)
                .is_some_and(|state| state.members.contains(&user)),
            _ => false,
        }
    }

    pub(super) fn is_verified(&self, id: &FactId) -> bool {
        self.anchor.is_confirmed(id) || self.path.is_some_and(|path| path.contains(id))
    }

    pub(super) fn author_is_current(&self, author: Subject) -> bool {
        (self.current_author)(author)
    }
}
