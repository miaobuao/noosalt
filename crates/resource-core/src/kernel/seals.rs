use std::collections::BTreeSet;

use resource_types::seal::ResourceSealProof;
use resource_types::{AccessDomainId, DomainControlId, FactId, ResourceId};

use super::Kernel;
use crate::RuleError;
use crate::files::{SignedResourceFact, ValidatedResourceSeal, ValidatedResourceSealChain};

impl Kernel {
    /// Authenticate exact public originals for one signed resource leaf before
    /// material IO. This checks claims, not metadata or completion. The control
    /// must still be pending; its predecessor need not yet be complete.
    pub fn check_resource_seal_evidence(
        &self,
        domain: AccessDomainId,
        control: DomainControlId,
        resource: ResourceId,
        proof: &ResourceSealProof,
        originals: &[SignedResourceFact],
    ) -> Result<(), RuleError> {
        self.authority(domain)?
            .resource_seal_predecessor(control, resource, proof)?;
        check_originals(
            domain,
            resource,
            proof.facts.as_slice().len(),
            |id| proof.facts.as_slice().binary_search(id).is_ok(),
            originals,
        )
    }

    /// Authenticate the entire path and its exact union of public originals
    /// before material IO. Repeated facts across leaves need one original;
    /// duplicate originals, omitted leaves and extra ancestry are rejected.
    /// This produces no metadata credential, confirmation or read capability.
    pub fn check_resource_seal_chain_evidence(
        &self,
        domain: AccessDomainId,
        resource: ResourceId,
        proofs: &[(DomainControlId, ResourceSealProof)],
        originals: &[SignedResourceFact],
    ) -> Result<(), RuleError> {
        self.authority(domain)?
            .resource_seal_validation_path(resource, proofs)?;
        let ids: BTreeSet<_> = proofs
            .iter()
            .flat_map(|(_, proof)| proof.facts.as_slice().iter().copied())
            .collect();
        check_originals(
            domain,
            resource,
            ids.len(),
            |id| ids.contains(id),
            originals,
        )
    }

    /// Validate only this leaf's retained metadata against its completed
    /// predecessor. The receipt grants no confirmation, member admission,
    /// secret access or output ability, and cannot complete the domain.
    pub fn validate_resource_seal<'a>(
        &self,
        domain: AccessDomainId,
        control: DomainControlId,
        resource: ResourceId,
        proof: &'a ResourceSealProof,
    ) -> Result<ValidatedResourceSeal<'a>, RuleError> {
        let base = self
            .authority(domain)?
            .resource_seal_predecessor(control, resource, proof)?;
        let basis = self.authority(domain)?.seal_basis(base, resource)?;
        self.files.validate_resource_seal(basis, &proof.facts)
    }

    /// Validate a continuous resource path from a completed anchor, including
    /// absence at every intervening control. The result is metadata evidence
    /// only: it never completes controls or grants service or secret access.
    pub fn validate_resource_seal_chain<'proof>(
        &self,
        domain: AccessDomainId,
        resource: ResourceId,
        proofs: &'proof [(DomainControlId, ResourceSealProof)],
    ) -> Result<ValidatedResourceSealChain<'proof>, RuleError> {
        let path = self
            .authority(domain)?
            .resource_seal_validation_path(resource, proofs)?;
        self.files.validate_resource_seal_chain(path)
    }
}

fn check_originals(
    domain: AccessDomainId,
    resource: ResourceId,
    expected_len: usize,
    includes: impl Fn(&FactId) -> bool,
    originals: &[SignedResourceFact],
) -> Result<(), RuleError> {
    if originals.len() != expected_len {
        return Err(RuleError::NonClosedSeal);
    }
    let mut seen = BTreeSet::new();
    for original in originals {
        let context = &original.encrypted.header.context;
        if context.domain != domain || context.resource != resource {
            return Err(RuleError::WrongScope);
        }
        let id = original.id();
        if !seen.insert(id) || !includes(&id) {
            return Err(RuleError::NonClosedSeal);
        }
    }
    Ok(())
}
