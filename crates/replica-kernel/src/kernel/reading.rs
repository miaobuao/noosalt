use std::collections::BTreeSet;

use protocol_types::seal::ResourceSealProof;
use protocol_types::{
    AccessDomainId, CanonicalSet, DomainControlId, FactId, ResourceId, ResourceKind, ResourceRef,
    ResourceWritePolicy, UserId,
};

use super::{Caller, Generations, Kernel};
use crate::authority::Authority;
use crate::files::{
    DirectoryView, LinearFileHistory, LogFact, LogHistory, OpenedResourceFact,
    ResourceHistoryBasis, ResourceMetadata, SettledEpoch, ValidatedResourcePath,
};
use crate::lifetime::{Invalidated, Revision};
use crate::{RuleError, Subject};

enum ReadBasis {
    Settled(DomainControlId),
    Path(ValidatedResourcePath),
}

pub(crate) struct DomainQualification {
    pub(crate) caller: Subject,
    instance: [u8; 32],
    pub(crate) domain: AccessDomainId,
    generations: Generations,
    lifetime: Revision,
    control: Revision,
}

impl DomainQualification {
    pub(crate) fn invalidations(&self) -> [Invalidated; 3] {
        [
            self.lifetime.closed(),
            self.control.closed(),
            self.generations.identities.closed(),
        ]
    }
}

pub(super) struct ReadQualification {
    scope: DomainQualification,
    pub(super) resource: ResourceId,
}

impl std::ops::Deref for ReadQualification {
    type Target = DomainQualification;

    fn deref(&self) -> &Self::Target {
        &self.scope
    }
}

/// Runtime qualification for one resource, not a persisted confirmation or a
/// source-disclosure grant. Each output also checks its current generations.
pub struct ReadHandle {
    qualification: ReadQualification,
    history: ReadBasis,
}

impl ReadHandle {
    pub(super) fn invalidations(&self) -> [Invalidated; 3] {
        self.qualification.invalidations()
    }

    pub(super) fn target(&self) -> ResourceRef {
        ResourceRef {
            domain: self.qualification.domain,
            resource: self.qualification.resource,
        }
    }

    pub(super) fn into_qualification(self) -> ReadQualification {
        self.qualification
    }

    fn basis<'a>(
        &'a self,
        authority: &'a Authority,
        identities_epoch: u64,
        current_author: &'a dyn Fn(Subject) -> bool,
    ) -> Result<ResourceHistoryBasis<'a>, RuleError> {
        match &self.history {
            ReadBasis::Settled(policy) => {
                if authority.current_control()? != *policy {
                    return Err(RuleError::StaleGeneration);
                }
                Ok(ResourceHistoryBasis::settled_with_epoch(
                    authority.seal_basis(*policy, self.qualification.resource)?,
                    SettledEpoch {
                        control: *policy,
                        authority_generation: authority.generation(),
                        identities_epoch,
                    },
                    current_author,
                ))
            }
            ReadBasis::Path(path) => {
                let head = authority.qualified_head()?;
                if head.control() != path.through() {
                    return Err(RuleError::StaleGeneration);
                }
                ResourceHistoryBasis::with_path(
                    authority.seal_basis(path.base(), self.qualification.resource)?,
                    head.resource_scope(self.qualification.resource),
                    path,
                    current_author,
                )
            }
        }
    }
}

impl Kernel {
    /// Recheck raw proof evidence at opening. A path must reach the current
    /// unique live head; an empty path requires that head's full completion.
    /// Neither form opens a new member's admission latch or grants a source.
    pub fn open_read(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        resource: ResourceId,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<ReadHandle, RuleError> {
        self.check_caller_local(caller)?;
        self.open_subject_read(caller.subject, domain, resource, proofs)
    }

    /// List all locally retained resource IDs in a readable domain.
    pub fn domain_resources(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
    ) -> Result<Vec<ResourceId>, RuleError> {
        let subject = self.caller_subject(caller)?;
        self.authority(domain)?.can_read_content(subject.user)?;
        Ok(self.files.domain_resources(domain))
    }

    /// Shared eligibility and disclosure basis after local caller or remote
    /// session authentication. Public reads still require one of those credentials.
    pub(crate) fn open_subject_read(
        &self,
        subject: Subject,
        domain: AccessDomainId,
        resource: ResourceId,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<ReadHandle, RuleError> {
        let qualification = self.qualify_subject_read(subject, domain, resource)?;
        let authority = self.authority(domain)?;
        let history = if let Some((tip, _)) = proofs.last() {
            if *tip != authority.qualified_head()?.control() {
                return Err(RuleError::StaleGeneration);
            }
            let path = authority.resource_seal_validation_path(resource, proofs)?;
            ReadBasis::Path(self.files.validate_resource_path(&path)?)
        } else {
            ReadBasis::Settled(authority.current_control()?)
        };
        Ok(ReadHandle {
            qualification,
            history,
        })
    }

    pub(crate) fn qualify_subject_domain(
        &self,
        subject: Subject,
        domain: AccessDomainId,
    ) -> Result<DomainQualification, RuleError> {
        self.current_subject(subject)?;
        let authority = self.authority(domain)?;
        authority.can_read_content(subject.user)?;
        Ok(DomainQualification {
            caller: subject,
            instance: self.instance,
            domain,
            generations: self.generations(domain)?,
            lifetime: self.lifetime.revision().clone(),
            control: authority.revision().clone(),
        })
    }

    pub(super) fn qualify_subject_read(
        &self,
        subject: Subject,
        domain: AccessDomainId,
        resource: ResourceId,
    ) -> Result<ReadQualification, RuleError> {
        Ok(ReadQualification {
            scope: self.qualify_subject_domain(subject, domain)?,
            resource,
        })
    }

    /// Only current, causally closed resource history is shared here. Merely
    /// retained work is preserved separately, not exposed by a metadata bypass.
    pub fn read_fact(
        &self,
        handle: &ReadHandle,
        id: FactId,
    ) -> Result<&OpenedResourceFact, RuleError> {
        let authority = self.check_read_handle(handle)?;
        let current_author = |subject| self.current_subject(subject).is_ok();
        let fact = self.files.qualify_resource_fact(
            id,
            &handle.basis(authority, self.identities_epoch, &current_author)?,
        )?;
        authority.can_disclose_source(handle.qualification.caller.user, fact.body().policy)?;
        Ok(fact)
    }

    /// A resource-scoped ordering, not a capability to read its selected facts.
    pub fn file_history(&self, handle: &ReadHandle) -> Result<LinearFileHistory, RuleError> {
        Ok(LinearFileHistory::new(
            self.readable_history(handle, ResourceKind::File)?,
        ))
    }

    /// Deterministic causal ordering of eligible `AppendLog` facts for one log stream.
    pub fn log_history(&self, handle: &ReadHandle) -> Result<LogHistory, RuleError> {
        let history = self.readable_history(handle, ResourceKind::AppendLog)?;
        let mut genesis = None;
        let mut segments = Vec::with_capacity(history.len());
        for &id in &history {
            let fact = self.files.fact(id).ok_or(RuleError::MissingFact(id))?;
            if fact.body().is_genesis() {
                genesis = Some(id);
            } else {
                segments.push(id);
            }
        }
        Ok(LogHistory::new(genesis, history, segments))
    }

    /// Current unconsumed segment tips authored by `author` in this log, or
    /// `[genesis]` if `author` has not yet appended any segment.
    pub fn log_author_tips(
        &self,
        handle: &ReadHandle,
        author: Subject,
    ) -> Result<CanonicalSet<FactId>, RuleError> {
        let history = self.readable_history(handle, ResourceKind::AppendLog)?;
        let mut tips = BTreeSet::new();
        let mut genesis = None;
        let mut consumed = Vec::new();
        for &id in &history {
            let fact = self.files.fact(id).ok_or(RuleError::MissingFact(id))?;
            let body = fact.body();
            if body.is_genesis() {
                genesis = Some(id);
            } else if body.author.subject == author {
                tips.insert(id);
                consumed.extend_from_slice(body.parents.as_slice());
            }
        }
        for parent in consumed {
            tips.remove(&parent);
        }
        if tips.is_empty()
            && let Some(gen_id) = genesis
        {
            tips.insert(gen_id);
        }
        Ok(CanonicalSet::new(tips.into_iter().collect()))
    }

    /// Read one authenticated `AppendLog` fact payload from a qualified handle.
    pub fn read_log_fact(&self, handle: &ReadHandle, id: FactId) -> Result<&LogFact, RuleError> {
        let fact = self.read_fact(handle, id)?;
        match &fact.body().metadata {
            ResourceMetadata::AppendLog(log_fact) => Ok(log_fact),
            _ => Err(RuleError::WrongResourceKind),
        }
    }

    /// Lists one directory without following references or granting access to
    /// its targets. Removed entries remain represented for explicit recovery.
    pub fn directory_view(&self, handle: &ReadHandle) -> Result<DirectoryView, RuleError> {
        let history = self.readable_history(handle, ResourceKind::Directory)?;
        Ok(self.files.directory_view(history))
    }

    pub fn directory_tips(&self, handle: &ReadHandle) -> Result<CanonicalSet<FactId>, RuleError> {
        let authority = self.check_read_handle(handle)?;
        if matches!(handle.history, ReadBasis::Settled(_)) {
            let current_author = |subject| self.current_subject(subject).is_ok();
            let basis = handle.basis(authority, self.identities_epoch, &current_author)?;
            if let Some((tip, policies)) = self
                .files
                .linear_directory_tip(handle.qualification.resource, &basis)?
            {
                for &policy in policies {
                    authority.can_disclose_source(handle.qualification.caller.user, policy)?;
                }
                return Ok(CanonicalSet::new(vec![tip]));
            }
        }
        let history = self.readable_history(handle, ResourceKind::Directory)?;
        self.directory_tips_from_history(&history)
    }

    /// Computes both `DirectoryView` and causal tips from a single readable
    /// history pass.
    pub fn directory_snapshot(
        &self,
        handle: &ReadHandle,
    ) -> Result<(DirectoryView, CanonicalSet<FactId>), RuleError> {
        let history = self.readable_history(handle, ResourceKind::Directory)?;
        let tips = self.directory_tips_from_history(&history)?;
        Ok((self.files.directory_view(history), tips))
    }

    fn directory_tips_from_history(
        &self,
        history: &[FactId],
    ) -> Result<CanonicalSet<FactId>, RuleError> {
        let mut tips: BTreeSet<_> = history.iter().copied().collect();
        for &id in history {
            let fact = self.files.fact(id).ok_or(RuleError::MissingFact(id))?;
            for parent in fact.body().parents.as_slice() {
                tips.remove(parent);
            }
        }
        Ok(CanonicalSet::new(tips.into_iter().collect()))
    }

    /// Disclosed kind of a locally retained readable resource, without probing
    /// type-specific readers.
    pub fn resource_kind(&self, handle: &ReadHandle) -> Result<Option<ResourceKind>, RuleError> {
        let _authority = self.check_read_handle(handle)?;
        let Some(kind) = self.files.resource_kind(
            handle.qualification.scope.domain,
            handle.qualification.resource,
        ) else {
            return Ok(None);
        };
        if self.readable_history(handle, kind)?.is_empty() {
            return Ok(None);
        }
        Ok(Some(kind))
    }

    /// Authenticated genesis write policy and creator for an eligible resource.
    /// Does not expose undisclosed or unsealed forks.
    pub fn resource_write_policy(
        &self,
        handle: &ReadHandle,
    ) -> Result<Option<(ResourceWritePolicy, UserId)>, RuleError> {
        let authority = self.check_read_handle(handle)?;
        let current_author = |subject| self.current_subject(subject).is_ok();
        let Some((genesis, _)) = self.files.eligible_genesis_kind(
            handle.qualification.resource,
            &handle.basis(authority, self.identities_epoch, &current_author)?,
        )?
        else {
            return Ok(None);
        };
        let fact = self
            .files
            .fact(genesis)
            .ok_or(RuleError::MissingFact(genesis))?;
        authority.can_disclose_source(handle.qualification.caller.user, fact.body().policy)?;
        let policy = fact
            .body()
            .genesis_write_policy()
            .ok_or(RuleError::InvalidResourceMetadata)?;
        Ok(Some((policy, fact.body().author.subject.user)))
    }

    /// Look up the domain's authenticated Space root directory if initialized.
    pub fn space_root(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
    ) -> Result<Option<ResourceRef>, RuleError> {
        self.check_caller(caller)?;
        self.authority(domain)?
            .can_read_content(caller.subject.user)?;
        let Some(resource) = self.files.space_root(domain) else {
            return Ok(None);
        };
        let handle = self.open_read(caller, domain, resource, &[])?;
        Ok(self
            .directory_view(&handle)?
            .space()
            .map(|space| space.space().root_ref()))
    }

    pub(crate) fn readable_history(
        &self,
        handle: &ReadHandle,
        kind: ResourceKind,
    ) -> Result<Vec<FactId>, RuleError> {
        let authority = self.check_read_handle(handle)?;
        let current_author = |subject| self.current_subject(subject).is_ok();
        let history = self.files.ordered_history(
            handle.qualification.resource,
            kind,
            handle.basis(authority, self.identities_epoch, &current_author)?,
        )?;
        // Filtering an unreadable operation (including a removal) would
        // fabricate a different resource state. Every contributor must pass.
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
            authority.can_disclose_source(handle.qualification.caller.user, policy)?;
            last_policy = Some(policy);
        }
        Ok(history)
    }

    pub(super) fn check_read_handle(&self, handle: &ReadHandle) -> Result<&Authority, RuleError> {
        self.check_read_qualification(&handle.qualification)
    }

    pub(super) fn check_read_qualification(
        &self,
        handle: &ReadQualification,
    ) -> Result<&Authority, RuleError> {
        self.check_domain_qualification(&handle.scope)
    }

    pub(crate) fn check_domain_qualification(
        &self,
        qualification: &DomainQualification,
    ) -> Result<&Authority, RuleError> {
        self.check_generations(
            qualification.instance,
            qualification.domain,
            &qualification.generations,
        )?;
        self.current_subject(qualification.caller)?;
        let authority = self.authority(qualification.domain)?;
        authority.can_read_content(qualification.caller.user)?;
        Ok(authority)
    }
}
