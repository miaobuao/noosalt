use protocol_types::{CanonicalSet, FactId, ProtocolProfileId, ResourceKind, ResourceRef, UserId};

use crate::RuleError;
use crate::authority::Role;

use super::{
    FileVersion, OpenedResourceFact, ResourceHistory, ResourceHistoryBasis, ResourceMetadata,
};

/// A product service resolves user intent into explicit metadata. This proposal
/// has no authority until the kernel validates it and binds a current author.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileVersionProposal {
    pub target: ResourceRef,
    pub profile: ProtocolProfileId,
    pub parents: CanonicalSet<FactId>,
    pub version: FileVersion,
}

impl ResourceHistory {
    pub(crate) fn validate_file_proposal(
        &self,
        proposal: &FileVersionProposal,
        basis: ResourceHistoryBasis<'_>,
        author_user: UserId,
        author_role: Role,
        has_valid_write_grant: bool,
    ) -> Result<(), RuleError> {
        if proposal.target.domain != basis.domain || proposal.target.resource != basis.resource {
            return Err(RuleError::WrongScope);
        }
        if proposal.version.content.domain() != proposal.target.domain {
            return Err(RuleError::InvalidResourceMetadata);
        }
        let metadata = ResourceMetadata::File(proposal.version.clone());
        let groups = basis.groups();
        let in_write_group =
            |policy| ResourceHistoryBasis::group_contains(groups, author_user, policy);
        if proposal.parents.as_slice().is_empty() {
            if self.contains_resource(proposal.target.domain, proposal.target.resource) {
                return Err(RuleError::ResourceAlreadyExists);
            }
            return self.authorize_metadata_write(
                true,
                &metadata,
                author_user,
                author_role,
                None,
                None,
                &in_write_group,
                has_valid_write_grant,
            );
        }
        let eligible_genesis =
            self.eligible_genesis(proposal.target.resource, ResourceKind::File, &basis)?;
        for parent in proposal.parents.as_slice() {
            let previous =
                self.proposal_source(proposal.target, *parent, eligible_genesis, &basis)?;
            if previous.body().profile != proposal.profile {
                return Err(RuleError::InvalidResourceMetadata);
            }
        }
        let genesis = self.facts[&proposal.parents.as_slice()[0]].genesis;
        self.authorize_metadata_write(
            false,
            &metadata,
            author_user,
            author_role,
            Some(genesis),
            None,
            &in_write_group,
            has_valid_write_grant,
        )?;
        if let Some(id) = proposal.version.adopted_from {
            let source = self.proposal_source(proposal.target, id, eligible_genesis, &basis)?;
            let ResourceMetadata::File(version) = &source.body().metadata else {
                unreachable!()
            };
            if source.body().profile != proposal.profile
                || version.content != proposal.version.content
            {
                return Err(RuleError::InvalidResourceMetadata);
            }
        }
        Ok(())
    }

    fn proposal_source(
        &self,
        target: ResourceRef,
        id: FactId,
        eligible_genesis: Option<FactId>,
        basis: &ResourceHistoryBasis<'_>,
    ) -> Result<&OpenedResourceFact, RuleError> {
        let fact = self.fact(id).ok_or(RuleError::MissingFact(id))?;
        if fact.body().domain != target.domain || fact.body().resource != target.resource {
            return Err(RuleError::WrongScope);
        }
        if !matches!(fact.body().metadata, ResourceMetadata::File(_)) {
            return Err(RuleError::WrongResourceKind);
        }
        let Some(expected_genesis) = eligible_genesis else {
            return Err(RuleError::ClosedPhase);
        };
        self.qualify_under_genesis(id, expected_genesis, basis)?;
        Ok(fact)
    }
}
