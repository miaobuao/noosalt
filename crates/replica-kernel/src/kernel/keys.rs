use std::collections::BTreeMap;
use std::sync::Arc;

use protocol_crypto::{
    DomainIndexKey, EntropySource, HpkeReceivingKey, PhaseSecret, open_index_envelope,
    seal_index_envelope, seal_key_envelope,
};
use protocol_types::envelope::{EnvelopeContextV1, EnvelopeRecipientV1, KeyEnvelopeV1};
use protocol_types::{
    AccessDomainId, DomainControlId, IntentNonce, ProtocolProfileId, UserControlId, UserId,
};

use super::{Caller, Generations, Kernel};
use crate::authority::Authority;
use crate::control::next;
use crate::identity::VerifiedDevice;
use crate::keys::{
    DomainIndexBinding, KeyDistribution, PhaseAccessGrant, PhaseAccessGrantSource, PhaseKeySource,
    PhaseMaterialEvidence, PhaseSecretBinding, RecipientPlan,
};
use crate::{RuleError, Subject};

struct ResolvedPhaseEnvelope<'a> {
    context: &'a EnvelopeContextV1,
    envelope: &'a KeyEnvelopeV1,
    index: Option<(&'a EnvelopeContextV1, &'a KeyEnvelopeV1)>,
}

/// Isolated effects for a signed control, not durable CryptoReady. The host
/// still has to protect the secret and persist the complete control atomically.
pub struct PreparedKeyDistribution {
    distribution: KeyDistribution,
    secret: PhaseSecret,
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
/// use replica_kernel::KeyPublication;
/// fn forge() -> KeyPublication { KeyPublication { phase: todo!(), source: todo!() } }
/// ```
pub struct KeyPublication {
    phase: PhaseSecretHandle,
    source: Arc<PhaseKeySource>,
    phase_grants: Vec<Arc<PhaseAccessGrantSource>>,
}

impl KeyPublication {
    /// Reuse the exact qualified source when checking protected material. The
    /// handle itself proves neither local persistence nor later output access.
    pub fn phase_secret_handle(&self) -> &PhaseSecretHandle {
        &self.phase
    }
}

/// Runtime qualification for one exact current phase, never serialized with
/// protected material. Recheck it before each subsequent secret-store access.
///
/// ```compile_fail
/// use replica_kernel::PhaseSecretHandle;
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
/// use replica_kernel::DomainIndexHandle;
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
    /// Preflight before protected-material IO. This grants no credential;
    /// preparation and later control signing recheck their own full rules.
    pub fn check_key_distribution_authority(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
    ) -> Result<(), RuleError> {
        self.check_caller(caller)?;
        if self.authority(domain)?.manager()?.host != caller.subject {
            return Err(RuleError::NotAuthorized);
        }
        Ok(())
    }

    pub fn prepare_key_distribution(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        profile: ProtocolProfileId,
        nonce: IntentNonce,
        index: &DomainIndexKey,
        entropy: &mut impl EntropySource,
    ) -> Result<PreparedKeyDistribution, RuleError> {
        self.check_key_distribution_authority(caller, domain)?;
        let authority = self.authority(domain)?;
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
        self.require_exact_current_recipients(&plan)?;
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
            distribution: KeyDistribution {
                plan,
                commitment: secret.commitment(&context),
                envelopes,
                index_envelopes,
            },
            secret,
        })
    }

    /// Build an O(1) incremental `PhaseAccessGrant` for `target_user`'s current
    /// devices covering both the active `PhaseSecret` and `DomainIndexKey`.
    #[expect(clippy::too_many_arguments)]
    pub fn prepare_phase_access_grant(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        target_user: UserId,
        nonce: IntentNonce,
        secret: &PhaseSecret,
        index: &DomainIndexKey,
        entropy: &mut impl EntropySource,
    ) -> Result<PhaseAccessGrant, RuleError> {
        self.check_caller(caller)?;
        let authority = self.authority(domain)?;
        let caller_role = authority
            .member_roles()?
            .get(&caller.subject.user)
            .copied()
            .ok_or(RuleError::NotAuthorized)?;
        if !matches!(
            caller_role,
            crate::authority::Role::Owner | crate::authority::Role::Manager { .. }
        ) {
            return Err(RuleError::NotAuthorized);
        }
        let source = authority.key_source()?;
        let binding = source.binding();
        if !secret.verify_commitment(&binding.context, binding.commitment) {
            return Err(protocol_crypto::CryptoError::SecretCommitmentMismatch.into());
        }
        self.check_domain_index_key(domain, index)?;
        let mut identities = BTreeMap::new();
        identities.insert(target_user, self.identity(target_user)?.current_control()?);
        let plan = RecipientPlan {
            domain,
            base: authority.current_control()?,
            phase: authority.current_phase()?,
            profile: source.distribution.plan.profile,
            nonce,
            recipients: self.recipients_at(&identities)?,
            identities,
        };
        self.require_exact_current_recipients(&plan)?;
        let context = plan.context();
        let envelopes = plan
            .recipients
            .iter()
            .map(|recipient| seal_key_envelope(&context, recipient, secret, entropy))
            .collect::<Result<_, _>>()?;
        let index_context = plan.index_context();
        let index_envelopes = plan
            .recipients
            .iter()
            .map(|recipient| seal_index_envelope(&index_context, recipient, index, entropy))
            .collect::<Result<_, _>>()?;
        Ok(PhaseAccessGrant {
            plan,
            source_binding: binding.clone(),
            envelopes,
            index_envelopes,
        })
    }

    /// Reacquire output qualification from the current complete signed source,
    /// not a retained preparation or a caller-supplied distribution. Any current
    /// reader may relay these recipient-bound bytes; this grants no management
    /// authority and proves neither their decryptability nor durable storage.
    pub fn open_key_publication(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
    ) -> Result<KeyPublication, RuleError> {
        let phase = self.open_phase_secret_handle(caller, domain)?;
        let authority = self.authority(domain)?;
        let source = authority.key_source()?;
        let phase_grants = authority.matching_phase_grants(source.binding().distribution);
        Ok(KeyPublication {
            phase,
            source: Arc::clone(source),
            phase_grants,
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
        let source = self.current_phase_source(caller.subject, domain)?;
        Ok(PhaseSecretHandle {
            caller: caller.subject,
            instance: self.instance,
            binding: source.binding().clone(),
            generations: self.generations(domain)?,
        })
    }

    /// Public evidence at a complete historical policy, not a current reader,
    /// secret-store handle or permission to publish. Current identity changes
    /// must not rewrite the exact source used by an already accepted policy.
    pub fn historical_phase_secret_source(
        &self,
        domain: AccessDomainId,
        policy: DomainControlId,
    ) -> Result<&PhaseSecretBinding, RuleError> {
        self.authority(domain)?
            .historical_phase_secret_source(policy)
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
        let authority = self.authority(binding.context.domain)?;
        let source = authority.key_source()?;
        let resolved = self.resolve_phase_envelope(authority, source, handle.caller, false)?;
        PhaseMaterialEvidence {
            binding,
            context: resolved.context,
            recipient: recipient(&self.current_subject(handle.caller)?),
            envelope: resolved.envelope,
        }
        .decrypt(key)
    }

    /// Receive only this current device's original signed phase envelope. The
    /// selected head may still await metadata seals; no output handle is opened.
    pub fn phase_material_evidence(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
    ) -> Result<PhaseMaterialEvidence<'_>, RuleError> {
        self.check_caller(caller)?;
        let authority = self.authority(domain)?;
        let (source, context, envelope) = self.phase_material_source(caller.subject, authority)?;
        Ok(PhaseMaterialEvidence {
            binding: source.binding(),
            context,
            recipient: recipient(&self.current_subject(caller.subject)?),
            envelope,
        })
    }

    /// Recheck receipt evidence at its original journal frontier. This cannot
    /// restore a live secret handle or confirm a domain-index observation.
    pub fn check_phase_material_observation(
        &self,
        subject: Subject,
        binding: &PhaseSecretBinding,
    ) -> Result<(), RuleError> {
        let authority = self.authority(binding.context.domain)?;
        let (source, _, _) = self.phase_material_source(subject, authority)?;
        if source.binding() != binding {
            return Err(RuleError::WrongScope);
        }
        Ok(())
    }

    fn phase_material_source<'a>(
        &self,
        subject: Subject,
        authority: &'a Authority,
    ) -> Result<
        (
            &'a Arc<PhaseKeySource>,
            &'a EnvelopeContextV1,
            &'a KeyEnvelopeV1,
        ),
        RuleError,
    > {
        self.current_subject(subject)?;
        let source = authority.material_key_source(subject.user)?;
        let resolved = self.resolve_phase_envelope(authority, source, subject, false)?;
        Ok((source, resolved.context, resolved.envelope))
    }

    /// Receive an original distribution from an explicit live selected ancestor.
    /// This does not grant historical reads or complete that policy's seals.
    pub fn phase_material_evidence_at(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        policy: DomainControlId,
    ) -> Result<PhaseMaterialEvidence<'_>, RuleError> {
        self.check_caller(caller)?;
        let authority = self.authority(domain)?;
        let (source, context, envelope) =
            self.phase_material_source_at(caller.subject, authority, policy)?;
        Ok(PhaseMaterialEvidence {
            binding: source.binding(),
            context,
            recipient: recipient(&self.current_subject(caller.subject)?),
            envelope,
        })
    }

    /// Replay the exact source at its original observation frontier, not today's
    /// head and not a scan for any distribution with matching material bytes.
    pub fn check_phase_material_observation_at(
        &self,
        subject: Subject,
        policy: DomainControlId,
        binding: &PhaseSecretBinding,
    ) -> Result<(), RuleError> {
        let authority = self.authority(binding.context.domain)?;
        let (source, _, _) = self.phase_material_source_at(subject, authority, policy)?;
        if source.binding() != binding {
            return Err(RuleError::WrongScope);
        }
        Ok(())
    }

    fn phase_material_source_at<'a>(
        &self,
        subject: Subject,
        authority: &'a Authority,
        policy: DomainControlId,
    ) -> Result<
        (
            &'a Arc<PhaseKeySource>,
            &'a EnvelopeContextV1,
            &'a KeyEnvelopeV1,
        ),
        RuleError,
    > {
        self.current_subject(subject)?;
        let source = authority.material_key_source_at(subject.user, policy)?;
        let resolved = self.resolve_phase_envelope(authority, source, subject, false)?;
        Ok((source, resolved.context, resolved.envelope))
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
        let authority = self.authority(binding.domain)?;
        let source = self.current_phase_source(handle.caller, binding.domain)?;
        let resolved = self.resolve_phase_envelope(authority, source, handle.caller, true)?;
        let (index_context, envelope) = resolved.index.ok_or(RuleError::NotAuthorized)?;
        let expected = recipient(&self.current_subject(handle.caller)?);
        let index = open_index_envelope(index_context, &expected, key, envelope)?;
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
            return Err(protocol_crypto::CryptoError::DomainMismatch.into());
        }
        if !index.verify_commitment(binding.commitment) {
            return Err(protocol_crypto::CryptoError::IndexCommitmentMismatch.into());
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
        let source = self.current_phase_source(subject, binding.context.domain)?;
        if source.binding() != binding {
            return Err(RuleError::WrongScope);
        }
        Ok(())
    }

    pub(super) fn current_phase_source(
        &self,
        subject: Subject,
        domain: AccessDomainId,
    ) -> Result<&Arc<PhaseKeySource>, RuleError> {
        self.current_subject(subject)?;
        let authority = self.authority(domain)?;
        authority.can_read(subject.user)?;
        let source = authority.key_source()?;
        self.resolve_phase_envelope(authority, source, subject, true)?;
        Ok(source)
    }

    fn verify_phase_recipients_unretired(
        &self,
        authority: &Authority,
        source: &PhaseKeySource,
    ) -> Result<(), RuleError> {
        let current_rev = authority
            .is_current_key_source(source)
            .then(|| self.scope_dependencies.revision(authority.domain()))
            .flatten();
        if let Some(rev) = current_rev
            && source.is_verified_at(rev)
        {
            return Ok(());
        }
        self.require_no_retired_recipients(&source.distribution.plan)?;
        for pg in authority.matching_phase_grants(source.binding().distribution) {
            if let Some(rev) = current_rev
                && pg.is_verified_at(rev)
            {
                continue;
            }
            self.require_no_retired_recipients(&pg.grant.plan)?;
            if let Some(rev) = current_rev {
                pg.mark_verified_at(rev.clone());
            }
        }
        if let Some(rev) = current_rev {
            source.mark_verified_at(rev.clone());
        }
        Ok(())
    }

    fn resolve_phase_envelope<'a>(
        &self,
        authority: &'a Authority,
        source: &'a PhaseKeySource,
        subject: Subject,
        require_index: bool,
    ) -> Result<ResolvedPhaseEnvelope<'a>, RuleError> {
        self.verify_phase_recipients_unretired(authority, source)?;
        if let Ok(env) = envelope_for(&source.distribution.envelopes, subject) {
            let index = if require_index {
                Some((
                    source.index_context(),
                    envelope_for(&source.distribution.index_envelopes, subject)?,
                ))
            } else {
                None
            };
            return Ok(ResolvedPhaseEnvelope {
                context: &source.binding().context,
                envelope: env,
                index,
            });
        }
        let pg = authority
            .phase_grant_for(subject, source.binding().distribution)
            .ok_or(RuleError::NotAuthorized)?;
        let env = envelope_for(&pg.grant.envelopes, subject)?;
        let index = if require_index {
            Some((
                pg.index_context(),
                envelope_for(&pg.grant.index_envelopes, subject)?,
            ))
        } else {
            None
        };
        Ok(ResolvedPhaseEnvelope {
            context: pg.phase_context(),
            envelope: env,
            index,
        })
    }

    /// Recheck immediately before every controlled fragment, including retries.
    pub fn key_envelope<'a>(
        &self,
        publication: &'a KeyPublication,
        recipient: Subject,
    ) -> Result<&'a KeyEnvelopeV1, RuleError> {
        self.phase_secret_binding(&publication.phase)?;
        if let Ok(env) = envelope_for(&publication.source.distribution.envelopes, recipient) {
            return Ok(env);
        }
        for pg in publication.phase_grants.iter().rev() {
            if let Ok(env) = envelope_for(&pg.grant.envelopes, recipient) {
                return Ok(env);
            }
        }
        Err(RuleError::NotAuthorized)
    }

    pub fn index_key_envelope<'a>(
        &self,
        publication: &'a KeyPublication,
        recipient: Subject,
    ) -> Result<&'a KeyEnvelopeV1, RuleError> {
        // The same barrier guards both purpose-separated output lists.
        self.key_envelope(publication, recipient)?;
        if let Ok(env) = envelope_for(&publication.source.distribution.index_envelopes, recipient) {
            return Ok(env);
        }
        for pg in publication.phase_grants.iter().rev() {
            if let Ok(env) = envelope_for(&pg.grant.index_envelopes, recipient) {
                return Ok(env);
            }
        }
        Err(RuleError::NotAuthorized)
    }

    pub(super) fn validate_phase_access_grant_at(
        &self,
        authority: &Authority,
        target_user: UserId,
        grant: &PhaseAccessGrant,
    ) -> Result<(), RuleError> {
        let plan = &grant.plan;
        if plan.domain != authority.domain()
            || plan.identities.len() != 1
            || !plan.identities.contains_key(&target_user)
            || self.recipients_at(&plan.identities)? != plan.recipients
            || !plan
                .recipients
                .iter()
                .eq(grant.envelopes.iter().map(|e| &e.recipient))
            || !plan
                .recipients
                .iter()
                .eq(grant.index_envelopes.iter().map(|e| &e.recipient))
        {
            return Err(RuleError::RecipientsMismatch);
        }
        Ok(())
    }

    pub(super) fn validate_key_distribution_at(
        &self,
        authority: &Authority,
        distribution: &KeyDistribution,
    ) -> Result<(), RuleError> {
        let domain = authority.domain();
        let plan = &distribution.plan;
        let members = authority.control_members_at(plan.base)?;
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

    pub(super) fn recipients_at(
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

    pub(super) fn require_exact_current_recipients(
        &self,
        plan: &RecipientPlan,
    ) -> Result<(), RuleError> {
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

    pub(super) fn require_no_retired_recipients(
        &self,
        plan: &RecipientPlan,
    ) -> Result<(), RuleError> {
        for user in plan.identities.keys() {
            let identity = self.identity(*user)?;
            if identity.current_control().is_err() {
                return Err(RuleError::StaleGeneration);
            }
        }
        for expected in &plan.recipients {
            let device = self
                .identity(expected.user)?
                .current_device(expected.device)
                .map_err(|_| RuleError::StaleGeneration)?;
            if recipient(&device) != *expected {
                return Err(RuleError::StaleGeneration);
            }
        }
        Ok(())
    }
}

pub(super) fn recipient(device: &VerifiedDevice) -> EnvelopeRecipientV1 {
    let registration = device.registration();
    EnvelopeRecipientV1 {
        user: registration.subject.user,
        device: registration.subject.device,
        key_id: registration.receiving_key_id(),
        public_key: registration.receiving_public_key,
    }
}

pub(crate) fn envelope_for(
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
