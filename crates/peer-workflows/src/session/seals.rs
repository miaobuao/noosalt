use std::collections::BTreeMap;

use protocol_crypto::EntropySource;
use protocol_types::seal::{HistorySealIndex, ResourceSealProof};
use protocol_types::{AccessDomainId, CanonicalSet, DomainControlId, ResourceId};
use replica_kernel::files::{
    SignedResourceFact, ValidatedResourceSeal, ValidatedResourceSealChain,
};
use replica_kernel::repository::Repository;
use replica_kernel::{ControlTransition, RuleError};

use super::ResourceSession;
use crate::IntentError;

impl<R: Repository> ResourceSession<R> {
    /// Reconstruct exact additions from the first committed completion. This
    /// trusted local read grants no peer disclosure or completion qualification.
    /// The derived locator reads one authenticated journal entry; claims and
    /// proof trees are not persisted as another authority ledger.
    pub fn local_history_seal_index(
        &self,
        domain: AccessDomainId,
        control: DomainControlId,
    ) -> Result<Option<HistorySealIndex>, IntentError> {
        self.local_history_seal_index_with_guard(domain, control, &mut || Ok(()))
    }

    pub(super) fn local_history_seal_index_with_guard(
        &self,
        domain: AccessDomainId,
        control: DomainControlId,
        guard: &mut impl FnMut() -> Result<(), IntentError>,
    ) -> Result<Option<HistorySealIndex>, IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        let Some(location) = self.control_evidence.seal(domain, control) else {
            return Ok(None);
        };
        let ControlTransition::FinishDomain {
            domain: stored_domain,
            control: stored_control,
            facts,
        } = self.read_control_evidence_with_guard(location, guard)?
        else {
            return Err(IntentError::InvalidSessionState);
        };
        if (stored_domain, stored_control) != (domain, control) {
            return Err(IntentError::InvalidSessionState);
        }
        // These originals were validated on commit/replay. Project their public
        // resource partition without reinterpreting current membership or basis.
        let mut claims: BTreeMap<_, Vec<_>> = BTreeMap::new();
        for fact in facts {
            claims
                .entry(fact.encrypted.header.context.resource)
                .or_default()
                .push(fact.id());
        }
        HistorySealIndex::new(
            domain,
            claims
                .into_iter()
                .map(|(resource, ids)| (resource, CanonicalSet::new(ids)))
                .collect(),
        )
        .map(Some)
        .map_err(|_| IntentError::InvalidSessionState)
    }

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
