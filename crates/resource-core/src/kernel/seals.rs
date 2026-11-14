use std::collections::BTreeSet;

use resource_types::seal::ResourceSealProof;
use resource_types::{AccessDomainId, CanonicalSet, DomainControlId, FactId, ResourceId};

use super::Kernel;
use crate::RuleError;
use crate::files::{SignedResourceFact, ValidatedResourceSeal, ValidatedResourceSealChain};

impl Kernel {
    /// Authenticate one signed leaf and its public originals before material
    /// IO. Already retained metadata may be omitted, but every other claimed
    /// original is required, without duplicates or extras. This checks claims,
    /// not completion. The pending control's predecessor need not be complete.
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
        self.check_seal_originals(
            domain,
            resource,
            proof.facts.as_slice().iter().copied().collect(),
            originals,
        )
    }

    /// Authenticate the path before material IO. Supplied originals plus
    /// already retained metadata must cover the exact unique union of leaves;
    /// duplicate originals, omitted boundaries and extra ancestry are rejected.
    /// This produces no confirmation, metadata credential or read capability.
    pub fn check_resource_seal_chain_evidence(
        &self,
        domain: AccessDomainId,
        resource: ResourceId,
        proofs: &[(DomainControlId, ResourceSealProof)],
        originals: &[SignedResourceFact],
    ) -> Result<(), RuleError> {
        let ids = self.resource_seal_chain_facts(domain, resource, proofs)?;
        self.check_seal_originals(domain, resource, ids, originals)
    }

    /// Plan one pending leaf without requiring its predecessor's metadata to
    /// be complete. Unknown facts have only their signed resource claim; their
    /// originals still need author, scope, metadata and closure validation.
    /// Like the chain query, this grants no acquisition or output capability.
    pub fn missing_resource_seal_facts(
        &self,
        domain: AccessDomainId,
        control: DomainControlId,
        resource: ResourceId,
        proof: &ResourceSealProof,
    ) -> Result<CanonicalSet<FactId>, RuleError> {
        self.authority(domain)?
            .resource_seal_predecessor(control, resource, proof)?;
        self.missing_seal_facts(domain, resource, proof.facts.as_slice().iter().copied())
    }

    /// Plan missing metadata only after authenticating every boundary and
    /// proof. Retained originals must have the claimed resource mapping, but
    /// are not made eligible by this query. The result is a local fetch hint,
    /// not an authorization to acquire or disclose any fact or body.
    pub fn missing_resource_seal_chain_facts(
        &self,
        domain: AccessDomainId,
        resource: ResourceId,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<CanonicalSet<FactId>, RuleError> {
        let ids = self.resource_seal_chain_facts(domain, resource, proofs)?;
        self.missing_seal_facts(domain, resource, ids)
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

    fn resource_seal_chain_facts(
        &self,
        domain: AccessDomainId,
        resource: ResourceId,
        proofs: &[(DomainControlId, ResourceSealProof)],
    ) -> Result<BTreeSet<FactId>, RuleError> {
        self.authority(domain)?
            .resource_seal_validation_path(resource, proofs)?;
        Ok(proofs
            .iter()
            .flat_map(|(_, proof)| proof.facts.as_slice().iter().copied())
            .collect())
    }

    fn check_seal_originals(
        &self,
        domain: AccessDomainId,
        resource: ResourceId,
        mut expected: BTreeSet<FactId>,
        originals: &[SignedResourceFact],
    ) -> Result<(), RuleError> {
        if originals.len() > expected.len() {
            return Err(RuleError::NonClosedSeal);
        }
        for original in originals {
            let context = &original.encrypted.header.context;
            if context.domain != domain || context.resource != resource {
                return Err(RuleError::WrongScope);
            }
            if !expected.remove(&original.id()) {
                return Err(RuleError::NonClosedSeal);
            }
        }
        // Only exact claimed IDs can reuse retained metadata. Other local
        // candidates cannot fill a gap or become part of the trusted prefix.
        for id in expected {
            if !self.has_resource_seal_fact(domain, resource, id)? {
                return Err(RuleError::NonClosedSeal);
            }
        }
        Ok(())
    }

    fn has_resource_seal_fact(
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

    fn missing_seal_facts(
        &self,
        domain: AccessDomainId,
        resource: ResourceId,
        ids: impl IntoIterator<Item = FactId>,
    ) -> Result<CanonicalSet<FactId>, RuleError> {
        let mut missing = Vec::new();
        for id in ids {
            if !self.has_resource_seal_fact(domain, resource, id)? {
                missing.push(id);
            }
        }
        Ok(CanonicalSet::new(missing))
    }
}
