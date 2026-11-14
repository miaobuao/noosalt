use std::collections::BTreeMap;
use std::sync::Arc;

use resource_crypto::{
    DomainIndexKey, EntropySource, HpkeReceivingKey, PhaseSecret, open_index_envelope,
    open_key_envelope, seal_index_envelope, seal_key_envelope,
};
use resource_types::envelope::{EnvelopeRecipientV1, KeyEnvelopeV1};
use resource_types::{AccessDomainId, IntentNonce, ProtocolProfileId, UserControlId, UserId};

use super::{Caller, Generations, Kernel};
use crate::control::next;
use crate::identity::VerifiedDevice;
use crate::keys::{DomainIndexBinding, KeyDistribution, PhaseSecretBinding, RecipientPlan};
use crate::{RuleError, Subject};

/// Isolated effects for a signed control, not durable CryptoReady. The host
/// still has to protect the secret and persist the complete control atomically.
pub struct PreparedKeyDistribution {
    caller: Subject,
    instance: [u8; 32],
    distribution: KeyDistribution,
    secret: PhaseSecret,
    generations: Generations,
}

impl PreparedKeyDistribution {
    pub fn distribution(&self) -> &KeyDistribution {
        &self.distribution
    }

    pub fn secret(&self) -> &PhaseSecret {
        &self.secret
    }
}

/// In-memory output barrier only; never evidence of a successful durable save.
///
/// ```compile_fail
/// use resource_core::KeyPublication;
/// fn forge() -> KeyPublication { KeyPublication { caller: todo!(), instance: todo!(), distribution: todo!(), generations: todo!() } }
/// ```
pub struct KeyPublication {
    caller: Subject,
    instance: [u8; 32],
    distribution: Arc<KeyDistribution>,
    generations: Generations,
}

/// Runtime qualification for one exact current phase, never serialized with
/// protected material. Recheck it before each subsequent secret-store access.
///
/// ```compile_fail
/// use resource_core::PhaseSecretHandle;
/// fn forge() -> PhaseSecretHandle {
///     PhaseSecretHandle { caller: todo!(), instance: todo!(), binding: todo!(), generations: todo!() }
/// }
/// ```
pub struct PhaseSecretHandle {
    caller: Subject,
    instance: [u8; 32],
    binding: PhaseSecretBinding,
    generations: Generations,
}

impl PhaseSecretHandle {
    pub fn subject(&self) -> Subject {
        self.caller
    }
}

/// Current access to stable domain material, not a serializable credential.
/// It does not require the next phase's distribution to have completed.
///
/// ```compile_fail
/// use resource_core::DomainIndexHandle;
/// fn forge() -> DomainIndexHandle {
///     DomainIndexHandle { caller: todo!(), instance: todo!(), binding: todo!(), generations: todo!() }
/// }
/// ```
pub struct DomainIndexHandle {
    caller: Subject,
    instance: [u8; 32],
    binding: DomainIndexBinding,
    generations: Generations,
}

impl DomainIndexHandle {
    pub fn subject(&self) -> Subject {
        self.caller
    }
}

impl Kernel {
    pub fn prepare_key_distribution(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        profile: ProtocolProfileId,
        nonce: IntentNonce,
        index: &DomainIndexKey,
        entropy: &mut impl EntropySource,
    ) -> Result<PreparedKeyDistribution, RuleError> {
        self.check_caller(caller)?;
        let authority = self.authority(domain)?;
        if authority.manager()?.host != caller.subject {
            return Err(RuleError::NotAuthorized);
        }
        self.check_domain_index_key(domain, index)?;
        let mut identities = BTreeMap::new();
        for user in authority.members()? {
            identities.insert(user, self.identity(user)?.current_control()?);
        }
        let plan = RecipientPlan {
            domain,
            base: authority.current_control()?,
            phase: next(authority.current_phase()?)?,
            profile,
            nonce,
            recipients: self.recipients_at(&identities)?,
            identities,
        };
        self.require_current_recipients(&plan)?;
        let secret = PhaseSecret::generate(entropy)?;
        let context = plan.context();
        let envelopes = plan
            .recipients
            .iter()
            .map(|recipient| seal_key_envelope(&context, recipient, &secret, entropy))
            .collect::<Result<_, _>>()?;
        let index_context = plan.index_context();
        let index_envelopes = plan
            .recipients
            .iter()
            .map(|recipient| seal_index_envelope(&index_context, recipient, index, entropy))
            .collect::<Result<_, _>>()?;
        Ok(PreparedKeyDistribution {
            caller: caller.subject,
            instance: self.instance,
            distribution: KeyDistribution {
                plan,
                commitment: secret.commitment(&context),
                envelopes,
                index_envelopes,
            },
            secret,
            generations: self.generations(domain)?,
        })
    }

    pub fn open_key_publication(
        &self,
        caller: &Caller,
        prepared: &PreparedKeyDistribution,
    ) -> Result<KeyPublication, RuleError> {
        self.check_caller(caller)?;
        let plan = &prepared.distribution.plan;
        let generations = self.generations(plan.domain)?;
        if prepared.instance != self.instance
            || prepared.caller != caller.subject
            || prepared.generations.lock != generations.lock
            || prepared.generations.identities != generations.identities
        {
            return Err(RuleError::StaleGeneration);
        }
        let authority = self.authority(plan.domain)?;
        authority.can_read(caller.subject.user)?;
        let distribution = authority.key_distribution()?;
        if **distribution != prepared.distribution {
            return Err(RuleError::WaitingKeys);
        }
        self.require_current_recipients(plan)?;
        Ok(KeyPublication {
            caller: caller.subject,
            instance: self.instance,
            distribution: Arc::clone(distribution),
            generations,
        })
    }

    /// Open only the locally selected, signed, current complete distribution.
    /// The returned secret is a protected-store effect, not a continuing access
    /// capability: later content output must still check its own generations.
    pub fn open_current_phase_secret(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        key: &HpkeReceivingKey,
    ) -> Result<PhaseSecret, RuleError> {
        let handle = self.open_phase_secret_handle(caller, domain)?;
        self.decrypt_phase_secret(&handle, key)
    }

    pub fn open_phase_secret_handle(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
    ) -> Result<PhaseSecretHandle, RuleError> {
        self.check_caller(caller)?;
        let distribution = self.current_phase_distribution(caller.subject, domain)?;
        Ok(PhaseSecretHandle {
            caller: caller.subject,
            instance: self.instance,
            binding: PhaseSecretBinding::of(distribution),
            generations: self.generations(domain)?,
        })
    }

    /// Does not rescan recipients or rehash their complete distribution on the
    /// hot path. Original control/identity changes invalidate the same marker.
    pub fn phase_secret_binding<'a>(
        &self,
        handle: &'a PhaseSecretHandle,
    ) -> Result<&'a PhaseSecretBinding, RuleError> {
        let domain = handle.binding.context.domain;
        self.check_generations(handle.instance, domain, &handle.generations)?;
        self.current_subject(handle.caller)?;
        self.authority(domain)?.can_read(handle.caller.user)?;
        Ok(&handle.binding)
    }

    pub fn decrypt_phase_secret(
        &self,
        handle: &PhaseSecretHandle,
        key: &HpkeReceivingKey,
    ) -> Result<PhaseSecret, RuleError> {
        let binding = self.phase_secret_binding(handle)?;
        let distribution = self.authority(binding.context.domain)?.key_distribution()?;
        let expected = recipient(&self.current_subject(handle.caller)?);
        let envelope = envelope_for(&distribution.envelopes, handle.caller)?;
        let secret = open_key_envelope(&binding.context, &expected, key, envelope)?;
        if !secret.verify_commitment(&binding.context, binding.commitment) {
            return Err(resource_crypto::CryptoError::SecretCommitmentMismatch.into());
        }
        Ok(secret)
    }

    pub fn open_domain_index_handle(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
    ) -> Result<DomainIndexHandle, RuleError> {
        self.check_caller(caller)?;
        let authority = self.authority(domain)?;
        authority.can_read(caller.subject.user)?;
        Ok(DomainIndexHandle {
            caller: caller.subject,
            instance: self.instance,
            binding: authority.domain_index_binding().clone(),
            generations: self.generations(domain)?,
        })
    }

    pub fn domain_index_binding<'a>(
        &self,
        handle: &'a DomainIndexHandle,
    ) -> Result<&'a DomainIndexBinding, RuleError> {
        self.check_generations(handle.instance, handle.binding.domain, &handle.generations)?;
        self.current_subject(handle.caller)?;
        self.authority(handle.binding.domain)?
            .can_read(handle.caller.user)?;
        Ok(&handle.binding)
    }

    /// First receipt must come from this device's own current complete signed
    /// plan and match the immutable genesis, even if its AEAD is valid.
    pub fn decrypt_domain_index_key(
        &self,
        handle: &DomainIndexHandle,
        key: &HpkeReceivingKey,
    ) -> Result<DomainIndexKey, RuleError> {
        let binding = self.domain_index_binding(handle)?;
        let distribution = self.current_phase_distribution(handle.caller, binding.domain)?;
        let expected = recipient(&self.current_subject(handle.caller)?);
        let envelope = envelope_for(&distribution.index_envelopes, handle.caller)?;
        let index =
            open_index_envelope(&distribution.plan.index_context(), &expected, key, envelope)?;
        self.check_domain_index_key(binding.domain, &index)?;
        Ok(index)
    }

    /// Check material against the immutable signed genesis, not a caller or
    /// output capability. Shared workflows must separately recheck authority.
    pub fn check_domain_index_key(
        &self,
        domain: AccessDomainId,
        index: &DomainIndexKey,
    ) -> Result<(), RuleError> {
        let binding = self.authority(domain)?.domain_index_binding();
        if index.domain() != domain {
            return Err(resource_crypto::CryptoError::DomainMismatch.into());
        }
        if !index.verify_commitment(binding.commitment) {
            return Err(resource_crypto::CryptoError::IndexCommitmentMismatch.into());
        }
        Ok(())
    }

    pub fn check_domain_index_observation(
        &self,
        subject: Subject,
        binding: &DomainIndexBinding,
        source: &PhaseSecretBinding,
    ) -> Result<(), RuleError> {
        self.check_phase_secret_observation(subject, source)?;
        if self
            .authority(source.context.domain)?
            .domain_index_binding()
            != binding
        {
            return Err(RuleError::WrongScope);
        }
        Ok(())
    }

    /// Reverify a protected local observation at its original replay frontier.
    /// This checks data only: it returns neither a secret nor a live handle.
    pub fn check_phase_secret_observation(
        &self,
        subject: Subject,
        binding: &PhaseSecretBinding,
    ) -> Result<(), RuleError> {
        let distribution = self.current_phase_distribution(subject, binding.context.domain)?;
        if PhaseSecretBinding::of(distribution) != *binding {
            return Err(RuleError::WrongScope);
        }
        Ok(())
    }

    fn current_phase_distribution(
        &self,
        subject: Subject,
        domain: AccessDomainId,
    ) -> Result<&Arc<KeyDistribution>, RuleError> {
        self.current_subject(subject)?;
        let authority = self.authority(domain)?;
        authority.can_read(subject.user)?;
        let distribution = authority.key_distribution()?;
        self.require_current_recipients(&distribution.plan)?;
        envelope_for(&distribution.envelopes, subject)?;
        envelope_for(&distribution.index_envelopes, subject)?;
        Ok(distribution)
    }

    /// Recheck immediately before every controlled fragment, including retries.
    pub fn key_envelope<'a>(
        &self,
        publication: &'a KeyPublication,
        recipient: Subject,
    ) -> Result<&'a KeyEnvelopeV1, RuleError> {
        let domain = publication.distribution.plan.domain;
        self.check_generations(publication.instance, domain, &publication.generations)?;
        self.current_subject(publication.caller)?;
        self.authority(domain)?.can_read(publication.caller.user)?;
        envelope_for(&publication.distribution.envelopes, recipient)
    }

    pub fn index_key_envelope<'a>(
        &self,
        publication: &'a KeyPublication,
        recipient: Subject,
    ) -> Result<&'a KeyEnvelopeV1, RuleError> {
        // The same barrier guards both purpose-separated output lists.
        self.key_envelope(publication, recipient)?;
        envelope_for(&publication.distribution.index_envelopes, recipient)
    }

    pub(super) fn validate_key_distribution(
        &self,
        domain: AccessDomainId,
        distribution: &KeyDistribution,
    ) -> Result<(), RuleError> {
        let plan = &distribution.plan;
        let members = self.authority(domain)?.members_at(plan.base)?;
        if plan.domain != domain
            || members != plan.identities.keys().copied().collect::<Vec<_>>()
            || self.recipients_at(&plan.identities)? != plan.recipients
            || !plan
                .recipients
                .iter()
                .eq(distribution.envelopes.iter().map(|e| &e.recipient))
            || !plan
                .recipients
                .iter()
                .eq(distribution.index_envelopes.iter().map(|e| &e.recipient))
        {
            return Err(RuleError::RecipientsMismatch);
        }
        Ok(())
    }

    fn recipients_at(
        &self,
        identities: &BTreeMap<UserId, UserControlId>,
    ) -> Result<Vec<EnvelopeRecipientV1>, RuleError> {
        let mut recipients = Vec::new();
        for (user, frontier) in identities {
            for device in self.identity(*user)?.devices_at(*frontier)? {
                recipients.push(recipient(&device));
            }
        }
        recipients.sort();
        Ok(recipients)
    }

    fn require_current_recipients(&self, plan: &RecipientPlan) -> Result<(), RuleError> {
        let mut recipients = Vec::new();
        for (user, frontier) in &plan.identities {
            let identity = self.identity(*user)?;
            if identity.current_control()? != *frontier {
                return Err(RuleError::StaleGeneration);
            }
            for device in identity.active_devices()? {
                recipients.push(recipient(&device));
            }
        }
        recipients.sort();
        if recipients != plan.recipients {
            return Err(RuleError::StaleGeneration);
        }
        Ok(())
    }
}

fn recipient(device: &VerifiedDevice) -> EnvelopeRecipientV1 {
    let registration = device.registration();
    EnvelopeRecipientV1 {
        user: registration.subject.user,
        device: registration.subject.device,
        key_id: registration.receiving_key_id(),
        public_key: registration.receiving_public_key,
    }
}

fn envelope_for(
    envelopes: &[KeyEnvelopeV1],
    subject: Subject,
) -> Result<&KeyEnvelopeV1, RuleError> {
    let index = envelopes
        .binary_search_by_key(&(subject.user, subject.device), |envelope| {
            (envelope.recipient.user, envelope.recipient.device)
        })
        .map_err(|_| RuleError::NotAuthorized)?;
    Ok(&envelopes[index])
}
