use protocol_types::fact::FactContextV1;
use protocol_types::{AccessDomainId, CanonicalSet, FactId, ResourceId};

use super::Kernel;
use crate::RuleError;
use crate::authority::WriterAuthorization;
use crate::files::{OpenedResourceFact, ValidatedResourceFact};
use crate::keys::PhaseSecretBinding;

/// Historical author and source evidence for validating private metadata, not
/// current service access, a verified seal, or a secret-store handle.
///
/// ```compile_fail
/// use replica_kernel::HistoricalFactEvidence;
/// fn forge() -> HistoricalFactEvidence<'static> {
///     HistoricalFactEvidence { writer: todo!(), source: todo!() }
/// }
/// ```
pub struct HistoricalFactEvidence<'a> {
    writer: WriterAuthorization,
    source: &'a PhaseSecretBinding,
}

impl HistoricalFactEvidence<'_> {
    /// Original signed public binding only. Material must already have been
    /// received and confirmed through its independently authorized path.
    pub fn source(&self) -> &PhaseSecretBinding {
        self.source
    }
}

impl Kernel {
    /// A verified control projection can establish past authorship while its
    /// resource metadata is missing. No completion or member latch is opened.
    pub fn historical_fact_evidence(
        &self,
        context: &FactContextV1,
    ) -> Result<HistoricalFactEvidence<'_>, RuleError> {
        let authority = self.authority(context.domain)?;
        let device = self
            .identity(context.author.subject.user)?
            .historical_device(context.author)?;
        let writer = authority.historical_writer(context.policy, &device)?;
        let source = authority.control_phase_secret_source(context.policy)?;
        if source.context.profile != context.profile {
            return Err(RuleError::WrongScope);
        }
        Ok(HistoricalFactEvidence { writer, source })
    }

    /// Preserve verified metadata without promoting it to shared state or
    /// checking whether its historical author still has current membership.
    pub fn retain_history_candidate(
        &mut self,
        fact: &OpenedResourceFact,
    ) -> Result<FactId, RuleError> {
        let validated = self.validate_historical(fact)?;
        let id = fact.id();
        self.files.retain(validated);
        Ok(id)
    }

    /// Inspect retained metadata only; this does not grant an output right.
    pub fn has_resource_fact(
        &self,
        domain: AccessDomainId,
        resource: ResourceId,
        id: FactId,
    ) -> Result<bool, RuleError> {
        let Some(fact) = self.files.fact(id) else {
            return Ok(false);
        };
        let body = fact.body();
        if body.domain != domain || body.resource != resource {
            return Err(RuleError::WrongScope);
        }
        Ok(true)
    }

    pub(super) fn missing_resource_facts(
        &self,
        domain: AccessDomainId,
        resource: ResourceId,
        ids: impl IntoIterator<Item = FactId>,
    ) -> Result<CanonicalSet<FactId>, RuleError> {
        let mut missing = Vec::new();
        for id in ids {
            if !self.has_resource_fact(domain, resource, id)? {
                missing.push(id);
            }
        }
        Ok(CanonicalSet::new(missing))
    }

    pub(super) fn validate_historical(
        &self,
        fact: &OpenedResourceFact,
    ) -> Result<ValidatedResourceFact, RuleError> {
        let evidence = self.historical_fact_evidence(&fact.original().encrypted.header.context)?;
        if fact.source() != evidence.source {
            return Err(RuleError::WrongScope);
        }
        if let Some(grant) = fact.body().write_grant.as_deref() {
            self.identity(grant.issuer.subject.user)?
                .historical_device(grant.issuer)?;
        }
        self.files.validate(fact, &evidence.writer)
    }
}
