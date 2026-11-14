use resource_core::files::{SignedResourceFact, ValidatedResourceSeal, ValidatedResourceSealChain};
use resource_core::repository::Repository;
use resource_crypto::EntropySource;
use resource_types::seal::ResourceSealProof;
use resource_types::{AccessDomainId, DomainControlId, ResourceId};

use super::ResourceSession;
use crate::IntentError;

impl<R: Repository> ResourceSession<R> {
    /// Authenticate one exact leaf before material IO, then retain supplied
    /// originals in causal order through the normal candidate journal. Already
    /// retained originals may be omitted. Each new original has its own
    /// transaction: failure preserves candidates, not partial confirmation.
    /// Neither this proof nor the receipt is stored as authority.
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

    /// Authenticate all boundaries and the union of supplied and already
    /// retained originals before material IO. New originals use the ordinary
    /// candidate journal in causal order; failure preserves committed candidates,
    /// never a partial confirmation or a reusable validation prefix. An empty
    /// retry after all originals are retained needs no material IO or entropy.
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
