use std::collections::BTreeMap;

use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::seal::ResourceSealProof;
use protocol_types::{AccessDomainId, DomainControlId, ResourceId, ResourceRef};
use replica_kernel::{Kernel, RuleError};

use crate::IntentError;

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct CachedResourceSealProof {
    pub domain: AccessDomainId,
    pub control: DomainControlId,
    pub proof: ResourceSealProof,
}

impl WireValue for CachedResourceSealProof {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.control.encode(encoder);
        self.proof.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            domain: AccessDomainId::decode(decoder)?,
            control: DomainControlId::decode(decoder)?,
            proof: ResourceSealProof::decode(decoder)?,
        })
    }
}

#[derive(Default)]
pub(crate) struct ResourceSealProofIndex {
    proofs: BTreeMap<(AccessDomainId, ResourceId, DomainControlId), ResourceSealProof>,
    generation: u64,
}

pub(crate) struct DomainSealProofContext<'a> {
    index: &'a ResourceSealProofIndex,
    domain: AccessDomainId,
    authority: &'a replica_kernel::authority::Authority,
    controls: Vec<DomainControlId>,
}

impl<'a> DomainSealProofContext<'a> {
    pub fn cached_for_resource(
        &self,
        resource: ResourceId,
    ) -> Vec<(DomainControlId, ResourceSealProof)> {
        if self.controls.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(self.controls.len());
        for &control in &self.controls {
            let Some(proof) = self.index.proofs.get(&(self.domain, resource, control)) else {
                return Vec::new();
            };
            if self
                .authority
                .check_resource_seal_proof(control, resource, proof)
                .is_err()
            {
                return Vec::new();
            }
            out.push((control, proof.clone()));
        }
        out
    }
}

impl ResourceSealProofIndex {
    pub fn apply(
        &mut self,
        item: &CachedResourceSealProof,
        kernel: &Kernel,
    ) -> Result<(), IntentError> {
        if let Ok(authority) = kernel.authority(item.domain)
            && authority.pending(item.control).is_some()
        {
            authority.check_resource_seal_proof(item.control, item.proof.resource, &item.proof)?;
        }
        self.proofs.insert(
            (item.domain, item.proof.resource, item.control),
            item.proof.clone(),
        );
        self.generation = self.generation.wrapping_add(1);
        Ok(())
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn contains(
        &self,
        domain: AccessDomainId,
        resource: ResourceId,
        control: DomainControlId,
    ) -> bool {
        self.proofs.contains_key(&(domain, resource, control))
    }

    pub fn for_domain<'a>(
        &'a self,
        domain: AccessDomainId,
        kernel: &'a Kernel,
    ) -> Option<DomainSealProofContext<'a>> {
        let authority = kernel.authority(domain).ok()?;
        let head = authority.qualified_control().ok()?;
        let plan = authority.seal_boundary_plan(head).ok()?;
        Some(DomainSealProofContext {
            index: self,
            domain,
            authority,
            controls: plan.controls().to_vec(),
        })
    }

    pub fn cached_for_target(
        &self,
        target: ResourceRef,
        kernel: &Kernel,
    ) -> Vec<(DomainControlId, ResourceSealProof)> {
        self.for_domain(target.domain, kernel)
            .map(|ctx| ctx.cached_for_resource(target.resource))
            .unwrap_or_default()
    }

    pub fn validate_for_cache(
        domain: AccessDomainId,
        control: DomainControlId,
        proof: &ResourceSealProof,
        kernel: &Kernel,
    ) -> Result<bool, IntentError> {
        let authority = kernel.authority(domain)?;
        if authority.is_control_ready(control)? {
            return Ok(false);
        }
        if authority.pending(control).is_none() {
            return Err(RuleError::WrongScope.into());
        }
        authority.check_resource_seal_proof(control, proof.resource, proof)?;
        Ok(true)
    }

    pub fn encode_snapshot(&self, encoder: &mut Encoder) {
        encoder.array(self.proofs.len() as u64);
        for (&(domain, _, control), proof) in &self.proofs {
            CachedResourceSealProof {
                domain,
                control,
                proof: proof.clone(),
            }
            .encode(encoder);
        }
    }

    pub fn decode_snapshot(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let count = decoder.array_len()?;
        let mut proofs = BTreeMap::new();
        for _ in 0..count {
            let item = CachedResourceSealProof::decode(decoder)?;
            if proofs
                .insert((item.domain, item.proof.resource, item.control), item.proof)
                .is_some()
            {
                return Err(DecodeError::InvalidValue);
            }
        }
        Ok(Self {
            proofs,
            generation: 0,
        })
    }
}
