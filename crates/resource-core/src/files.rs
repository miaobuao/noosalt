//! File-version metadata rules. Payload bytes are never decoded or merged here.

use std::collections::{BTreeMap, BTreeSet};

use resource_crypto::{
    DeviceSigner, DeviceSigningPurpose, SigningDomain, verify_ed25519_signature,
};
use resource_types::codec::{Encoder, SchemaVersion, WireValue};
use resource_types::{
    AccessDomainId, CanonicalSet, DomainControlId, Ed25519Signature, FactId, ObjectId,
    ProtocolProfileId, ResourceId,
};

use crate::authority::{SealBasis, WriterAuthorization};
use crate::control::ModelValue;
use crate::{DeviceRef, RuleError};

mod linear;
pub use linear::LinearFileHistory;

/// Opaque file-root metadata used by the model, never plaintext file bytes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileFact {
    pub domain: AccessDomainId,
    pub resource: ResourceId,
    pub profile: ProtocolProfileId,
    pub author: DeviceRef,
    pub policy: DomainControlId,
    pub initialize: bool,
    /// Observed legal versions used as causal bases. Automatic history ordering
    /// never rewrites this set or creates dependencies between adjacent items.
    pub parents: CanonicalSet<FactId>,
    pub root: ObjectId,
    pub length: u64,
    /// Audit reference only; never a substitute for a legal causal dependency.
    pub adopted_from: Option<FactId>,
}

impl ModelValue for FileFact {
    fn encode_model(&self, encoder: &mut Encoder) {
        encoder.array(12);
        SchemaVersion.encode(encoder);
        self.domain.encode(encoder);
        self.resource.encode(encoder);
        self.profile.encode(encoder);
        self.author.encode_model(encoder);
        self.policy.encode(encoder);
        encoder.boolean(self.initialize);
        self.parents.encode(encoder);
        self.root.encode(encoder);
        encoder.unsigned(self.length);
        match self.adopted_from {
            Some(id) => id.encode(encoder),
            None => encoder.null(),
        }
        encoder.unsigned(0); // File-version metadata.
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignedFileFact {
    pub body: FileFact,
    pub signature: Ed25519Signature,
}

impl SignedFileFact {
    pub fn sign(body: FileFact, signer: &impl DeviceSigner) -> Result<Self, RuleError> {
        if body.author.subject.device != signer.device_id() {
            return Err(RuleError::WrongSubject);
        }
        let signature =
            signer.sign_device(DeviceSigningPurpose::ContentFact, &body.model_bytes())?;
        Ok(Self { body, signature })
    }

    pub fn id(&self) -> FactId {
        let mut encoder = Encoder::default();
        encoder.array(2);
        self.body.encode_model(&mut encoder);
        self.signature.encode(&mut encoder);
        FactId::from_object_id(ObjectId::for_stored_object(&encoder.into_bytes()))
    }

    pub(crate) fn verify_signature(&self) -> Result<(), RuleError> {
        verify_ed25519_signature(
            self.body.author.subject.device.as_bytes(),
            SigningDomain::ContentFact,
            &self.body.model_bytes(),
            &self.signature,
        )?;
        Ok(())
    }
}

pub struct ValidatedFileFact {
    fact: SignedFileFact,
    phase: u64,
    genesis: FactId,
}

/// Only file-history validation can create this proof, not an administrator signature.
///
/// ```compile_fail
/// use resource_core::files::ValidatedSeal;
/// fn forge() -> ValidatedSeal { ValidatedSeal { domain: todo!(), base: todo!(), additions: todo!() } }
/// ```
pub struct ValidatedSeal {
    pub(crate) domain: AccessDomainId,
    pub(crate) base: DomainControlId,
    pub(crate) additions: CanonicalSet<FactId>,
}

#[derive(Default)]
pub struct FileHistory {
    facts: BTreeMap<FactId, ValidatedFileFact>,
    genesis: BTreeMap<ResourceId, BTreeSet<FactId>>,
    resources: BTreeMap<(AccessDomainId, ResourceId), BTreeSet<FactId>>,
}

impl FileHistory {
    pub fn fact(&self, id: FactId) -> Option<&SignedFileFact> {
        self.facts.get(&id).map(|fact| &fact.fact)
    }
    pub fn len(&self) -> usize {
        self.facts.len()
    }
    pub fn is_empty(&self) -> bool {
        self.facts.is_empty()
    }

    pub fn validate(
        &self,
        fact: &SignedFileFact,
        authorization: &WriterAuthorization,
    ) -> Result<ValidatedFileFact, RuleError> {
        let body = &fact.body;
        if authorization.domain != body.domain
            || authorization.policy != body.policy
            || authorization.device != body.author
        {
            return Err(RuleError::WrongScope);
        }
        fact.verify_signature()?;
        let genesis = if body.initialize {
            if !body.parents.as_slice().is_empty() || body.adopted_from.is_some() {
                return Err(RuleError::InvalidFileMetadata);
            }
            fact.id()
        } else {
            let mut genesis = None;
            if body.parents.as_slice().is_empty() {
                return Err(RuleError::InvalidFileMetadata);
            }
            for parent in body.parents.as_slice() {
                let previous = self
                    .facts
                    .get(parent)
                    .ok_or(RuleError::MissingFact(*parent))?;
                let previous_body = &previous.fact.body;
                if previous_body.domain != body.domain
                    || previous_body.resource != body.resource
                    || previous_body.profile != body.profile
                    || genesis.is_some_and(|id| id != previous.genesis)
                {
                    return Err(RuleError::InvalidFileMetadata);
                }
                genesis = Some(previous.genesis);
            }
            genesis.unwrap()
        };
        Ok(ValidatedFileFact {
            fact: fact.clone(),
            phase: authorization.phase,
            genesis,
        })
    }

    pub fn retain(&mut self, validated: ValidatedFileFact) {
        let id = validated.fact.id();
        if self.facts.contains_key(&id) {
            return;
        }
        let body = &validated.fact.body;
        if body.initialize {
            self.genesis.entry(body.resource).or_default().insert(id);
        }
        self.resources
            .entry((body.domain, body.resource))
            .or_default()
            .insert(id);
        self.facts.insert(id, validated);
    }

    pub fn validate_current_ancestry(
        &self,
        fact: &SignedFileFact,
        basis: SealBasis<'_>,
    ) -> Result<(), RuleError> {
        if !basis.policies.contains(&fact.body.policy) {
            return Err(RuleError::ClosedPhase);
        }
        let mut pending = fact.body.parents.as_slice().to_vec();
        let mut visited = BTreeSet::new();
        while let Some(id) = pending.pop() {
            if basis.sealed.contains(&id) || !visited.insert(id) {
                continue;
            }
            let previous = self.fact(id).ok_or(RuleError::MissingFact(id))?;
            if !basis.policies.contains(&previous.body.policy) {
                return Err(RuleError::ClosedPhase);
            }
            pending.extend(previous.body.parents.as_slice());
        }
        Ok(())
    }

    /// Only additions and their indexed conflicts are visited. Existing seals
    /// already attest the baseline; body objects need not be downloaded.
    pub fn validate_seal(
        &self,
        basis: SealBasis<'_>,
        additions: &CanonicalSet<FactId>,
    ) -> Result<ValidatedSeal, RuleError> {
        let added: BTreeSet<_> = additions.as_slice().iter().copied().collect();
        let included = |id: &FactId| basis.sealed.contains(id) || added.contains(id);
        for id in &added {
            let candidate = self.facts.get(id).ok_or(RuleError::MissingFact(*id))?;
            let body = &candidate.fact.body;
            if body.domain != basis.domain {
                return Err(RuleError::WrongScope);
            }
            if !basis.sealed.contains(id)
                && (candidate.phase != basis.phase || !basis.policies.contains(&body.policy))
            {
                return Err(RuleError::ClosedPhase);
            }
            if body
                .parents
                .as_slice()
                .iter()
                .any(|parent| !included(parent))
            {
                return Err(RuleError::NonClosedSeal);
            }
            if self.genesis[&body.resource]
                .iter()
                .any(|other| *other != candidate.genesis && included(other))
            {
                return Err(RuleError::InvalidFileMetadata);
            }
        }
        Ok(ValidatedSeal {
            domain: basis.domain,
            base: basis.policy,
            additions: additions.clone(),
        })
    }
}
