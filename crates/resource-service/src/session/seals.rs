use resource_core::files::{SignedResourceFact, ValidatedResourceSeal, ValidatedResourceSealChain};
use resource_core::repository::Repository;
use resource_crypto::EntropySource;
use resource_types::seal::ResourceSealProof;
use resource_types::{AccessDomainId, DomainControlId, ResourceId};

use super::ResourceSession;
use crate::IntentError;

impl<R: Repository> ResourceSession<R> {
    /// Authenticate one exact leaf before material IO, then retain originals in
    /// causal order through the normal candidate journal. Each original has its
    /// own transaction: failure preserves committed candidates, not a partial
    /// confirmation. Neither this proof nor the receipt is stored as authority.
    pub fn retain_resource_seal<'a>(
        &mut self,
        domain: AccessDomainId,
        control: DomainControlId,
        resource: ResourceId,
        proof: &'a ResourceSealProof,
        originals: &[SignedResourceFact],
        entropy: &mut impl EntropySource,
    ) -> Result<ValidatedResourceSeal<'a>, IntentError> {
        self.check_ready()?;
        self.kernel
            .check_resource_seal_evidence(domain, control, resource, proof, originals)?;
        self.retain_seal_originals(originals, entropy)?;
        Ok(self
            .kernel
            .validate_resource_seal(domain, control, resource, proof)?)
    }

    /// Authenticate all boundaries and the exact unique originals before any
    /// material IO, then reuse the ordinary per-original candidate journal.
    /// Originals are supplied in causal order; a failure preserves committed
    /// prefixes, never a partial confirmation or a reusable validation prefix.
    pub fn retain_resource_seal_chain<'a>(
        &mut self,
        domain: AccessDomainId,
        resource: ResourceId,
        proofs: &'a [(DomainControlId, ResourceSealProof)],
        originals: &[SignedResourceFact],
        entropy: &mut impl EntropySource,
    ) -> Result<ValidatedResourceSealChain<'a>, IntentError> {
        self.check_ready()?;
        self.kernel
            .check_resource_seal_chain_evidence(domain, resource, proofs, originals)?;
        self.retain_seal_originals(originals, entropy)?;
        Ok(self
            .kernel
            .validate_resource_seal_chain(domain, resource, proofs)?)
    }

    fn retain_seal_originals(
        &mut self,
        originals: &[SignedResourceFact],
        entropy: &mut impl EntropySource,
    ) -> Result<(), IntentError> {
        for original in originals {
            self.retain_history_candidate(original, entropy)?;
        }
        Ok(())
    }
}
