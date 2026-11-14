use std::collections::BTreeSet;

use resource_types::seal::ResourceSealProof;
use resource_types::{AccessDomainId, DomainControlId, ResourceId};

use super::Kernel;
use crate::RuleError;
use crate::files::{SignedResourceFact, ValidatedResourceSeal};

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
        self.resource_seal_base(domain, control, resource, proof)?;
        if originals.len() != proof.facts.as_slice().len() {
            return Err(RuleError::NonClosedSeal);
        }
        let mut seen = BTreeSet::new();
        for original in originals {
            let context = &original.encrypted.header.context;
            if context.domain != domain || context.resource != resource {
                return Err(RuleError::WrongScope);
            }
            let id = original.id();
            if !seen.insert(id) || proof.facts.as_slice().binary_search(&id).is_err() {
                return Err(RuleError::NonClosedSeal);
            }
        }
        Ok(())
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
        let base = self.resource_seal_base(domain, control, resource, proof)?;
        let basis = self.authority(domain)?.seal_basis(base, resource)?;
        self.files.validate_resource_seal(basis, &proof.facts)
    }

    fn resource_seal_base(
        &self,
        domain: AccessDomainId,
        control: DomainControlId,
        resource: ResourceId,
        proof: &ResourceSealProof,
    ) -> Result<DomainControlId, RuleError> {
        let authority = self.authority(domain)?;
        if !authority.has_control(control) {
            return Err(RuleError::MissingControl(control.object_id()));
        }
        let record = authority.pending(control).ok_or(RuleError::ClosedPhase)?;
        if proof.resource != resource {
            return Err(RuleError::WrongScope);
        }
        proof
            .verify(domain, record.request.body.action.seal)
            .map_err(|_| RuleError::NonClosedSeal)?;
        Ok(record.request.body.predecessor)
    }
}
