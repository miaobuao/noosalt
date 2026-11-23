use std::collections::BTreeMap;
use std::sync::Arc;

use protocol_crypto::{
    DomainIndexKey, EntropySource, HpkeReceivingKey, PhaseSecret, open_index_envelope,
    seal_index_envelope, seal_key_envelope,
};
use protocol_types::envelope::{
    EnvelopeContextV1, EnvelopeRecipientV1, KEY_SHARD_TARGET_RECIPIENTS, KeyEnvelopeShardV1,
    KeyEnvelopeV1, KeyShardProofV1,
};
use protocol_types::{
    AccessDomainId, DomainControlId, IntentNonce, ObjectId, ProtocolProfileId, UserControlId,
    UserId,
};

use super::{Caller, Generations, Kernel};
use crate::authority::Authority;
use crate::control::next;
use crate::identity::VerifiedDevice;
use crate::keys::{
    DomainIndexBinding, KeyDistribution, KeyDistributionPayload, KeyShardTree, PhaseAccessGrant,
    PhaseAccessGrantSource, PhaseKeySource, PhaseMaterialEvidence, PhaseMaterialEvidenceKind,
    PhaseSecretBinding, PublicReadKeyMaterial, RecipientPlan,
};
use crate::{RuleError, Subject};

struct ResolvedPhaseEnvelope<'a> {
    context: &'a EnvelopeContextV1,
    envelope: KeyEnvelopeV1,
    index: Option<(&'a EnvelopeContextV1, KeyEnvelopeV1)>,
}

/// Isolated effects for a signed control, not durable CryptoReady. The host
/// still has to protect the secret and persist the complete control atomically.
pub struct PreparedKeyDistribution {
    distribution: KeyDistribution,
    secret: PhaseSecret,
    shards: Option<KeyShardTree>,
}

impl PreparedKeyDistribution {
    pub fn distribution(&self) -> &KeyDistribution {
        &self.distribution
    }

    pub fn secret(&self) -> &PhaseSecret {
        &self.secret
    }

    pub fn shards(&self) -> Option<&KeyShardTree> {
        self.shards.as_ref()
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
    shards: Vec<Arc<KeyEnvelopeShardV1>>,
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
        let base = authority.current_control()?;
        let phase = next(authority.current_phase()?)?;
        if authority.visibility() == protocol_types::DomainVisibility::PublicRead {
            let zero_root = ObjectId::from_bytes([0; 32]);
            let context = KeyDistribution::context_for_parts(
                domain, base, phase, profile, nonce, 0, 0, 0, zero_root,
            );
            let secret = PhaseSecret::generate(entropy)?;
            let material = PublicReadKeyMaterial {
                phase_secret: *secret.expose_secret(),
                index_key: *index.expose_secret(),
            };
            let distribution = KeyDistribution {
                domain,
                base,
                phase,
                profile,
                nonce,
                member_count: 0,
                recipient_count: 0,
                shard_count: 0,
                plan_root: zero_root,
                shards_root: zero_root,
                commitment: secret.commitment(&context),
                payload: KeyDistributionPayload::PublicRead(Box::new(material)),
            };
            return Ok(PreparedKeyDistribution {
                distribution,
                secret,
                shards: None,
            });
        }
        let members = authority.members()?;
        if members.is_empty() {
            return Err(RuleError::RecipientsMismatch);
        }

        // Partition sorted members into <= KEY_SHARD_TARGET_RECIPIENTS shards
        // without splitting any single user across shard boundaries.
        let mut planned: Vec<(BTreeMap<UserId, UserControlId>, Vec<EnvelopeRecipientV1>)> =
            Vec::new();
        let mut current_identities = BTreeMap::new();
        let mut current_recipients = Vec::new();
        for user in members {
            let identity = self.identity(user)?;
            let frontier = identity.current_control()?;
            let mut user_recipients: Vec<EnvelopeRecipientV1> = identity
                .active_devices()?
                .into_iter()
                .map(|device| recipient(&device))
                .collect();
            user_recipients.sort();
            if !current_identities.is_empty()
                && current_recipients.len() + user_recipients.len() > KEY_SHARD_TARGET_RECIPIENTS
            {
                planned.push((
                    std::mem::take(&mut current_identities),
                    std::mem::take(&mut current_recipients),
                ));
            }
            current_identities.insert(user, frontier);
            current_recipients.extend(user_recipients);
        }
        if !current_identities.is_empty() {
            planned.push((current_identities, current_recipients));
        }

        let shard_count = u32::try_from(planned.len()).map_err(|_| RuleError::CounterExhausted)?;
        let (plan_root, member_count, recipient_count) =
            KeyShardTree::compute_plan_root(&planned).map_err(|_| RuleError::RecipientsMismatch)?;
        let context = KeyDistribution::context_for_parts(
            domain,
            base,
            phase,
            profile,
            nonce,
            member_count,
            recipient_count,
            shard_count,
            plan_root,
        );
        let index_context = KeyDistribution::index_context_for_parts(
            domain,
            base,
            phase,
            profile,
            nonce,
            member_count,
            recipient_count,
            shard_count,
            plan_root,
        );

        let secret = PhaseSecret::generate(entropy)?;
        let mut shards = Vec::with_capacity(planned.len());
        for (idx, (identities, recipients)) in planned.into_iter().enumerate() {
            let first_user = *identities
                .first_key_value()
                .ok_or(RuleError::RecipientsMismatch)?
                .0;
            let last_user = *identities
                .last_key_value()
                .ok_or(RuleError::RecipientsMismatch)?
                .0;
            let envelopes = recipients
                .iter()
                .map(|r| seal_key_envelope(&context, r, &secret, entropy))
                .collect::<Result<Vec<_>, _>>()?;
            let index_envelopes = recipients
                .iter()
                .map(|r| seal_index_envelope(&index_context, r, index, entropy))
                .collect::<Result<Vec<_>, _>>()?;
            shards.push(KeyEnvelopeShardV1 {
                shard_index: u32::try_from(idx).map_err(|_| RuleError::RecipientsMismatch)?,
                first_user,
                last_user,
                identities,
                recipients,
                envelopes,
                index_envelopes,
            });
        }
        let tree = KeyShardTree::from_shards(shards).map_err(|_| RuleError::RecipientsMismatch)?;
        debug_assert_eq!(tree.plan_root(), plan_root);
        let payload = if tree.shard_count() == 1 {
            KeyDistributionPayload::Inline(Box::new(tree.shards()[0].clone()))
        } else {
            KeyDistributionPayload::External
        };
        let distribution = KeyDistribution {
            domain,
            base,
            phase,
            profile,
            nonce,
            member_count: tree.member_count(),
            recipient_count: tree.recipient_count(),
            shard_count: tree.shard_count(),
            plan_root: tree.plan_root(),
            shards_root: tree.shards_root(),
            commitment: secret.commitment(&context),
            payload,
        };
        Ok(PreparedKeyDistribution {
            distribution,
            secret,
            shards: Some(tree),
        })
    }

    /// Verify a content-addressed `KeyShardProofV1` against the accepted
    /// `PhaseKeySource` for `(domain, distribution)`, check every member in the
    /// shard against `distribution.base` and every locally known `Identity`, and
    /// install it into memory. Returns `Ok(true)` if newly installed.
    pub fn install_key_shard_proof(
        &mut self,
        domain: AccessDomainId,
        distribution: ObjectId,
        proof: &KeyShardProofV1,
    ) -> Result<bool, RuleError> {
        if self.locked {
            return Err(RuleError::Locked);
        }
        let authority = self.authority(domain)?;
        let source = authority
            .key_source_by_distribution(distribution)
            .cloned()
            .ok_or(RuleError::WrongScope)?;
        if !source.distribution.verify_shard_proof(proof) {
            return Err(RuleError::RecipientsMismatch);
        }
        for &user in proof.shard.identities.keys() {
            if !authority.has_member_at(source.distribution.base, user)? {
                return Err(RuleError::RecipientsMismatch);
            }
        }
        for (&user, &ctrl) in &proof.shard.identities {
            if let Some(identity) = self.identities.get(&user) {
                let mut expected: Vec<EnvelopeRecipientV1> = identity
                    .devices_at(ctrl)?
                    .into_iter()
                    .map(|device| recipient(&device))
                    .collect();
                expected.sort();
                let actual: Vec<&EnvelopeRecipientV1> = proof
                    .shard
                    .recipients
                    .iter()
                    .filter(|r| r.user == user)
                    .collect();
                if expected.len() != actual.len()
                    || !expected.iter().zip(actual.iter()).all(|(a, b)| a == *b)
                {
                    return Err(RuleError::RecipientsMismatch);
                }
            }
        }
        let installed = source.install_verified_shard(proof.shard.clone());
        if installed {
            self.scope_dependencies.invalidate_domain(domain);
        }
        Ok(installed)
    }

    /// Return all selected phase policies whose `KeyDistribution` is `External`,
    /// covers `caller.subject.user` at `distribution.base`, and lacks an
    /// installed shard covering `caller.subject.user`.
    pub fn missing_key_shard_distributions(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
    ) -> Result<Vec<(DomainControlId, ObjectId)>, RuleError> {
        self.check_caller(caller)?;
        let authority = self.authority(domain)?;
        let user = caller.subject.user;
        let mut missing = Vec::new();
        for policy in authority.selected_phase_key_policies()? {
            let source = authority.control_key_source(policy)?;
            if source.distribution.is_external()
                && authority
                    .has_member_at(source.distribution.base, user)
                    .unwrap_or(false)
                && !source.has_shard_for_user(user)
            {
                missing.push((policy, source.binding().distribution));
            }
        }
        Ok(missing)
    }

    /// Build an O(1) incremental `PhaseAccessGrant` for `target_user`'s current
    /// devices covering both the active `PhaseSecret` and `DomainIndexKey`.
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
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
        if authority.visibility() == protocol_types::DomainVisibility::PublicRead {
            return Err(RuleError::InvalidChange);
        }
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
            profile: source.distribution.profile,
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
        let shards = source.installed_shards_snapshot();
        let phase_grants = authority.matching_phase_grants(source.binding().distribution);
        Ok(KeyPublication {
            phase,
            source: Arc::clone(source),
            shards,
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
        self.authority(domain)?
            .can_read_content(handle.caller.user)?;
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
        if let Some(material) = source.distribution.public_read_material() {
            if source.binding() != binding {
                return Err(RuleError::WrongScope);
            }
            source.distribution.verify_public_read_material(
                material,
                authority.domain_index_binding().commitment,
            )?;
            return Ok(PhaseSecret::from_bytes(material.phase_secret));
        }
        let resolved = self.resolve_phase_envelope(authority, source, handle.caller, false)?;
        PhaseMaterialEvidence {
            binding,
            kind: PhaseMaterialEvidenceKind::Envelope {
                context: resolved.context,
                recipient: recipient(&self.current_subject(handle.caller)?),
                envelope: Box::new(resolved.envelope),
            },
        }
        .decrypt(key)
    }

    /// Open publicly disclosed phase key material for any `PublicRead` domain
    /// at historical or live control `policy` without requiring domain membership.
    pub fn open_public_read_phase_secret(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        policy: DomainControlId,
    ) -> Result<PhaseSecret, RuleError> {
        self.check_caller(caller)?;
        let authority = self.authority(domain)?;
        if authority.visibility() != protocol_types::DomainVisibility::PublicRead {
            return Err(RuleError::InvalidChange);
        }
        authority.can_disclose_source(caller.subject.user, policy)?;
        let source = authority.control_key_source(policy)?;
        let material = source
            .distribution
            .public_read_material()
            .ok_or(RuleError::InvalidChange)?;
        source
            .distribution
            .verify_public_read_material(material, authority.domain_index_binding().commitment)?;
        Ok(PhaseSecret::from_bytes(material.phase_secret))
    }

    /// Open publicly disclosed domain index key for any `PublicRead` domain
    /// without requiring domain membership or an HPKE receiving key.
    pub fn open_public_read_domain_index(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
    ) -> Result<DomainIndexKey, RuleError> {
        self.check_caller(caller)?;
        let authority = self.authority(domain)?;
        if authority.visibility() != protocol_types::DomainVisibility::PublicRead {
            return Err(RuleError::InvalidChange);
        }
        authority.can_read_content(caller.subject.user)?;
        let source = authority.key_source()?;
        let material = source
            .distribution
            .public_read_material()
            .ok_or(RuleError::InvalidChange)?;
        let index = DomainIndexKey::from_bytes(domain, material.index_key);
        self.check_domain_index_key(domain, &index)?;
        Ok(index)
    }

    /// Receive only this current device's original signed phase envelope or public-read material.
    /// The selected head may still await metadata seals; no output handle is opened.
    pub fn phase_material_evidence(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
    ) -> Result<PhaseMaterialEvidence<'_>, RuleError> {
        self.check_caller(caller)?;
        let authority = self.authority(domain)?;
        let (source, kind) = self.phase_material_source(caller.subject, authority)?;
        Ok(PhaseMaterialEvidence {
            binding: source.binding(),
            kind,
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
        let (source, _) = self.phase_material_source(subject, authority)?;
        if source.binding() != binding {
            return Err(RuleError::WrongScope);
        }
        Ok(())
    }

    fn phase_material_source<'a>(
        &self,
        subject: Subject,
        authority: &'a Authority,
    ) -> Result<(&'a Arc<PhaseKeySource>, PhaseMaterialEvidenceKind<'a>), RuleError> {
        let device = self.current_subject(subject)?;
        let source = authority.material_key_source(subject.user)?;
        if let Some(material) = source.distribution.public_read_material() {
            source.distribution.verify_public_read_material(
                material,
                authority.domain_index_binding().commitment,
            )?;
            return Ok((source, PhaseMaterialEvidenceKind::PublicRead(material)));
        }
        let resolved = self.resolve_phase_envelope(authority, source, subject, false)?;
        Ok((
            source,
            PhaseMaterialEvidenceKind::Envelope {
                context: resolved.context,
                recipient: recipient(&device),
                envelope: Box::new(resolved.envelope),
            },
        ))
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
        let (source, kind) = self.phase_material_source_at(caller.subject, authority, policy)?;
        Ok(PhaseMaterialEvidence {
            binding: source.binding(),
            kind,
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
        let (source, _) = self.phase_material_source_at(subject, authority, policy)?;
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
    ) -> Result<(&'a Arc<PhaseKeySource>, PhaseMaterialEvidenceKind<'a>), RuleError> {
        let device = self.current_subject(subject)?;
        let source = authority.material_key_source_at(subject.user, policy)?;
        if let Some(material) = source.distribution.public_read_material() {
            source.distribution.verify_public_read_material(
                material,
                authority.domain_index_binding().commitment,
            )?;
            return Ok((source, PhaseMaterialEvidenceKind::PublicRead(material)));
        }
        let resolved = self.resolve_phase_envelope(authority, source, subject, false)?;
        Ok((
            source,
            PhaseMaterialEvidenceKind::Envelope {
                context: resolved.context,
                recipient: recipient(&device),
                envelope: Box::new(resolved.envelope),
            },
        ))
    }

    pub fn open_domain_index_handle(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
    ) -> Result<DomainIndexHandle, RuleError> {
        self.check_caller(caller)?;
        let authority = self.authority(domain)?;
        authority.can_read_content(caller.subject.user)?;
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
            .can_read_content(handle.caller.user)?;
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
        if let Some(material) = source.distribution.public_read_material() {
            source
                .distribution
                .verify_public_read_material(material, binding.commitment)?;
            let index = DomainIndexKey::from_bytes(binding.domain, material.index_key);
            self.check_domain_index_key(binding.domain, &index)?;
            return Ok(index);
        }
        let resolved = self.resolve_phase_envelope(authority, source, handle.caller, true)?;
        let (index_context, envelope) = resolved.index.ok_or(RuleError::NotAuthorized)?;
        let expected = recipient(&self.current_subject(handle.caller)?);
        let index = open_index_envelope(index_context, &expected, key, &envelope)?;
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
        authority.can_read_content(subject.user)?;
        let source = authority.key_source()?;
        if let Some(material) = source.distribution.public_read_material() {
            source.distribution.verify_public_read_material(
                material,
                authority.domain_index_binding().commitment,
            )?;
            return Ok(source);
        }
        self.resolve_phase_envelope(authority, source, subject, true)?;
        Ok(source)
    }

    fn verify_phase_recipients_unretired(
        &self,
        authority: &Authority,
        source: &PhaseKeySource,
        subject: Subject,
    ) -> Result<(), RuleError> {
        if self.identity(subject.user)?.current_control().is_err() {
            return Err(RuleError::StaleGeneration);
        }
        let current_rev = authority
            .is_current_key_source(source)
            .then(|| self.scope_dependencies.revision(authority.domain()))
            .flatten();
        if let Some(rev) = current_rev
            && source.is_verified_at(rev)
        {
            return Ok(());
        }
        match &source.distribution.payload {
            KeyDistributionPayload::Inline(shard) => {
                self.require_no_retired_recipients_for(&shard.identities, &shard.recipients)?;
            }
            KeyDistributionPayload::External => {
                for shard in source.installed_shards_snapshot() {
                    for &user in shard.identities.keys() {
                        if let Some(identity) = self.identities.get(&user)
                            && identity.current_control().is_err()
                        {
                            return Err(RuleError::StaleGeneration);
                        }
                    }
                    for expected in &shard.recipients {
                        if let Some(identity) = self.identities.get(&expected.user) {
                            let device = identity
                                .current_device(expected.device)
                                .map_err(|_| RuleError::StaleGeneration)?;
                            if recipient(&device) != *expected {
                                return Err(RuleError::StaleGeneration);
                            }
                        }
                    }
                }
            }
            KeyDistributionPayload::PublicRead(_) => {}
        }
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
        self.verify_phase_recipients_unretired(authority, source, subject)?;
        if let Some(shard) = source.shard_for_user(subject.user)
            && let Ok(env) = envelope_for(&shard.envelopes, subject)
        {
            let index = if require_index {
                Some((
                    source.index_context(),
                    envelope_for(&shard.index_envelopes, subject)?.clone(),
                ))
            } else {
                None
            };
            return Ok(ResolvedPhaseEnvelope {
                context: &source.binding().context,
                envelope: env.clone(),
                index,
            });
        }
        if let Some(pg) = authority.phase_grant_for(subject, source.binding().distribution) {
            let env = envelope_for(&pg.grant.envelopes, subject)?;
            let index = if require_index {
                Some((
                    pg.index_context(),
                    envelope_for(&pg.grant.index_envelopes, subject)?.clone(),
                ))
            } else {
                None
            };
            return Ok(ResolvedPhaseEnvelope {
                context: pg.phase_context(),
                envelope: env.clone(),
                index,
            });
        }
        if source.distribution.is_external()
            && authority
                .has_member_at(source.distribution.base, subject.user)
                .unwrap_or(false)
            && !source.has_shard_for_user(subject.user)
        {
            return Err(RuleError::WaitingKeys);
        }
        Err(RuleError::NotAuthorized)
    }

    /// Recheck immediately before every controlled fragment, including retries.
    pub fn key_envelope<'a>(
        &self,
        publication: &'a KeyPublication,
        recipient: Subject,
    ) -> Result<&'a KeyEnvelopeV1, RuleError> {
        self.phase_secret_binding(&publication.phase)?;
        if let Some(shard) = publication
            .shards
            .iter()
            .find(|s| s.covers_user(recipient.user) && s.identities.contains_key(&recipient.user))
            && let Ok(env) = envelope_for(&shard.envelopes, recipient)
        {
            return Ok(env);
        }
        for pg in publication.phase_grants.iter().rev() {
            if let Ok(env) = envelope_for(&pg.grant.envelopes, recipient) {
                return Ok(env);
            }
        }
        if publication.source.distribution.is_external()
            && self
                .authority(publication.source.distribution.domain)?
                .has_member_at(publication.source.distribution.base, recipient.user)
                .unwrap_or(false)
            && !publication.shards.iter().any(|s| {
                s.covers_user(recipient.user) && s.identities.contains_key(&recipient.user)
            })
        {
            return Err(RuleError::WaitingKeys);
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
        if let Some(shard) = publication
            .shards
            .iter()
            .find(|s| s.covers_user(recipient.user) && s.identities.contains_key(&recipient.user))
            && let Ok(env) = envelope_for(&shard.index_envelopes, recipient)
        {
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
        if distribution.domain != domain {
            return Err(RuleError::RecipientsMismatch);
        }
        match &distribution.payload {
            KeyDistributionPayload::Inline(shard) => {
                if authority.visibility() != protocol_types::DomainVisibility::PrivateEncrypted {
                    return Err(RuleError::InvalidChange);
                }
                if distribution.member_count == 0
                    || distribution.shard_count == 0
                    || distribution.member_count < distribution.shard_count
                {
                    return Err(RuleError::RecipientsMismatch);
                }
                let members = authority.control_members_at(distribution.base)?;
                if distribution.shard_count != 1
                    || shard.shard_index != 0
                    || members.len() != distribution.member_count as usize
                    || members != shard.identities.keys().copied().collect::<Vec<_>>()
                    || self.recipients_at(&shard.identities)? != shard.recipients
                    || shard.recipients.len() != distribution.recipient_count as usize
                    || shard.plan_leaf_id() != distribution.plan_root
                    || shard.shard_leaf_id() != distribution.shards_root
                    || !shard
                        .recipients
                        .iter()
                        .eq(shard.envelopes.iter().map(|e| &e.recipient))
                    || !shard
                        .recipients
                        .iter()
                        .eq(shard.index_envelopes.iter().map(|e| &e.recipient))
                {
                    return Err(RuleError::RecipientsMismatch);
                }
            }
            KeyDistributionPayload::External => {
                if authority.visibility() != protocol_types::DomainVisibility::PrivateEncrypted {
                    return Err(RuleError::InvalidChange);
                }
                if distribution.member_count == 0
                    || distribution.shard_count < 2
                    || distribution.member_count < distribution.shard_count
                    || distribution.member_count as usize
                        != authority.control_member_count_at(distribution.base)?
                {
                    return Err(RuleError::RecipientsMismatch);
                }
            }
            KeyDistributionPayload::PublicRead(material) => {
                if authority.visibility() != protocol_types::DomainVisibility::PublicRead {
                    return Err(RuleError::InvalidChange);
                }
                if distribution.member_count != 0
                    || distribution.recipient_count != 0
                    || distribution.shard_count != 0
                    || distribution.plan_root != ObjectId::from_bytes([0; 32])
                    || distribution.shards_root != ObjectId::from_bytes([0; 32])
                {
                    return Err(RuleError::RecipientsMismatch);
                }
                distribution.verify_public_read_material(
                    material,
                    authority.domain_index_binding().commitment,
                )?;
            }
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

    pub(super) fn require_exact_current_key_distribution_recipients(
        &self,
        domain: AccessDomainId,
        distribution: &KeyDistribution,
    ) -> Result<(), RuleError> {
        match &distribution.payload {
            KeyDistributionPayload::Inline(shard) => {
                self.require_exact_current_recipients_for(&shard.identities, &shard.recipients)
            }
            KeyDistributionPayload::External => {
                let authority = self.authority(domain)?;
                if distribution.member_count as usize
                    != authority.control_member_count_at(distribution.base)?
                {
                    return Err(RuleError::RecipientsMismatch);
                }
                if let Some(source) = authority.key_source_by_distribution(distribution.id()) {
                    for shard in source.installed_shards_snapshot() {
                        self.require_exact_current_recipients_for(
                            &shard.identities,
                            &shard.recipients,
                        )?;
                    }
                }
                Ok(())
            }
            KeyDistributionPayload::PublicRead(_) => {
                let authority = self.authority(domain)?;
                if authority.visibility() != protocol_types::DomainVisibility::PublicRead {
                    return Err(RuleError::InvalidChange);
                }
                Ok(())
            }
        }
    }

    pub(super) fn require_exact_current_recipients(
        &self,
        plan: &RecipientPlan,
    ) -> Result<(), RuleError> {
        self.require_exact_current_recipients_for(&plan.identities, &plan.recipients)
    }

    fn require_exact_current_recipients_for(
        &self,
        identities: &BTreeMap<UserId, UserControlId>,
        expected_recipients: &[EnvelopeRecipientV1],
    ) -> Result<(), RuleError> {
        let mut recipients = Vec::new();
        for (user, frontier) in identities {
            let identity = self.identity(*user)?;
            if identity.current_control()? != *frontier {
                return Err(RuleError::StaleGeneration);
            }
            for device in identity.active_devices()? {
                recipients.push(recipient(&device));
            }
        }
        recipients.sort();
        if recipients != expected_recipients {
            return Err(RuleError::StaleGeneration);
        }
        Ok(())
    }

    pub(super) fn require_no_retired_recipients(
        &self,
        plan: &RecipientPlan,
    ) -> Result<(), RuleError> {
        self.require_no_retired_recipients_for(&plan.identities, &plan.recipients)
    }

    fn require_no_retired_recipients_for(
        &self,
        identities: &BTreeMap<UserId, UserControlId>,
        expected_recipients: &[EnvelopeRecipientV1],
    ) -> Result<(), RuleError> {
        for user in identities.keys() {
            let identity = self.identity(*user)?;
            if identity.current_control().is_err() {
                return Err(RuleError::StaleGeneration);
            }
        }
        for expected in expected_recipients {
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
