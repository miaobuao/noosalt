use resource_core::files::{SignedResourceFact, ValidatedResourceSeal};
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
        for original in originals {
            self.retain_history_candidate(original, entropy)?;
        }
        Ok(self
            .kernel
            .validate_resource_seal(domain, control, resource, proof)?)
    }
}
