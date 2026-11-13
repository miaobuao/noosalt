use std::collections::BTreeMap;
use std::sync::Arc;

use resource_crypto::{
    EntropySource, HpkeReceivingKey, PhaseSecret, open_key_envelope, seal_key_envelope,
};
use resource_types::envelope::{EnvelopeRecipientV1, KeyEnvelopeV1};
use resource_types::{AccessDomainId, IntentNonce, ProtocolProfileId, UserControlId, UserId};

use super::{Caller, Generations, Kernel};
use crate::control::next;
use crate::identity::VerifiedDevice;
use crate::keys::{KeyDistribution, RecipientPlan};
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

impl Kernel {
    pub fn prepare_key_distribution(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        profile: ProtocolProfileId,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<PreparedKeyDistribution, RuleError> {
        self.check_caller(caller)?;
        let authority = self.authority(domain)?;
        if authority.manager()?.host != caller.subject {
            return Err(RuleError::NotAuthorized);
        }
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
        Ok(PreparedKeyDistribution {
            caller: caller.subject,
            instance: self.instance,
            distribution: KeyDistribution { plan, envelopes },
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
        self.check_caller(caller)?;
        let authority = self.authority(domain)?;
        authority.can_read(caller.subject.user)?;
        let distribution = authority.key_distribution()?;
        self.require_current_recipients(&distribution.plan)?;
        let expected = recipient(&self.current_subject(caller.subject)?);
        let envelope = envelope_for(distribution, caller.subject)?;
        Ok(open_key_envelope(
            &distribution.plan.context(),
            &expected,
            key,
            envelope,
        )?)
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
        envelope_for(&publication.distribution, recipient)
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
    distribution: &KeyDistribution,
    subject: Subject,
) -> Result<&KeyEnvelopeV1, RuleError> {
    let index = distribution
        .envelopes
        .binary_search_by_key(&(subject.user, subject.device), |envelope| {
            (envelope.recipient.user, envelope.recipient.device)
        })
        .map_err(|_| RuleError::NotAuthorized)?;
    Ok(&distribution.envelopes[index])
}
