use protocol_crypto::EntropySource;
use protocol_types::{
    AccessDomainId, CanonicalSet, DomainControlId, IntentNonce, ObjectId, OperationId,
    ProtocolProfileId, UserId,
};
use replica_kernel::authority::{DomainChange, DomainProposal};
use replica_kernel::keys::PhaseAccessGrant;
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, ControlStatus, RuleError};

use super::super::ResourceSession;
use crate::domain_index::StoredDomainIndexKey;
use crate::secrets::StoredPhaseSecret;
use crate::{DomainRotationIntent, HistoryKeyGrantIntent, IntentError};

pub(crate) enum RefreshMode {
    MemberActive { grant_prior_history: bool },
    MemberRemoved,
}

fn derive_id(
    label: &str,
    trigger: ObjectId,
    domain: AccessDomainId,
    policy: Option<DomainControlId>,
    user: UserId,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(label.as_bytes());
    hasher.update(trigger.as_bytes());
    hasher.update(domain.as_bytes());
    if let Some(policy) = policy {
        hasher.update(policy.object_id().as_bytes());
    }
    hasher.update(user.as_bytes());
    *hasher.finalize().as_bytes()
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit protocol/kernel parameters avoid transient parameter structs"
)]
pub(crate) fn refresh_domain_for_member<R: Repository>(
    session: &mut ResourceSession<R>,
    caller: &Caller,
    domain: AccessDomainId,
    profile: ProtocolProfileId,
    target_user: UserId,
    mode: RefreshMode,
    trigger: ObjectId,
    entropy: &mut impl EntropySource,
) -> Result<(), IntentError> {
    let caller_subject = session.kernel()?.caller_subject(caller)?;
    let (status, manager_host, target_is_member, target_user_control) = {
        let kernel = session.kernel()?;
        let authority = kernel.authority(domain)?;
        let user_ctrl = match &mode {
            RefreshMode::MemberActive { .. } => {
                Some(kernel.identity(target_user)?.current_control()?)
            }
            RefreshMode::MemberRemoved => None,
        };
        (
            authority.status(),
            authority.manager()?.host,
            authority.member_role(target_user)?.is_some(),
            user_ctrl,
        )
    };
    if status != ControlStatus::Ready || manager_host != caller_subject {
        return Ok(());
    }
    match &mode {
        RefreshMode::MemberActive { .. } if !target_is_member => {
            return Ok(());
        }
        RefreshMode::MemberRemoved if target_is_member => {
            return Ok(());
        }
        _ => {}
    }

    // Rotate current phase FIRST so any previously-current phase is closed
    // before planning prior-history grants, and all current devices receive
    // fresh phase + DomainIndexKey envelopes.
    let needs_rotate = match (&mode, target_user_control) {
        (RefreshMode::MemberActive { .. }, Some(user_ctrl)) => !session
            .kernel()?
            .authority(domain)?
            .current_phase_includes_user_control(target_user, user_ctrl),
        (RefreshMode::MemberRemoved, _) => !session
            .kernel()?
            .authority(domain)?
            .current_phase_excludes_user(target_user),
        _ => true,
    };
    if needs_rotate {
        let mut granted_phase_access = false;
        if matches!(mode, RefreshMode::MemberActive { .. })
            && session
                .kernel()?
                .open_phase_secret_handle(caller, domain)
                .is_ok()
        {
            let grant_nonce = IntentNonce::from_bytes(derive_id(
                "noosalt-refresh-phase-grant-v1",
                trigger,
                domain,
                None,
                target_user,
            ));
            if let Some(grant) = session.build_optional_phase_access_grant(
                caller,
                domain,
                target_user,
                true,
                grant_nonce,
                entropy,
            )? {
                let (predecessor, term, requester_ref, seal) = {
                    let kernel = session.kernel()?;
                    let authority = kernel.authority(domain)?;
                    (
                        authority.current_control()?,
                        authority.manager()?.term,
                        kernel
                            .identity(caller_subject.user)?
                            .current_device(caller_subject.device)?
                            .reference(),
                        kernel.current_seal_index(caller, domain)?,
                    )
                };
                let request = session.sign_domain_proposal_request(
                    caller_subject,
                    domain,
                    predecessor,
                    term,
                    requester_ref,
                    grant_nonce,
                    DomainProposal {
                        change: DomainChange::GrantPhaseAccess { grant },
                        seal: seal.commitment(),
                    },
                )?;
                let record =
                    session.issue_domain_control_with_stored_key(caller, request, entropy)?;
                let control = DomainControlId::from_object_id(record.object_id());
                if !session
                    .kernel()?
                    .authority(domain)?
                    .is_control_ready(control)?
                {
                    session.finish_domain(domain, control, &seal, entropy)?;
                }
                granted_phase_access = true;
            }
        }
        if !granted_phase_access {
            let rotate_op = OperationId::from_bytes(derive_id(
                "noosalt-refresh-rotate-op-v1",
                trigger,
                domain,
                None,
                target_user,
            ));
            let rotate_nonce = IntentNonce::from_bytes(derive_id(
                "noosalt-refresh-rotate-nonce-v1",
                trigger,
                domain,
                None,
                target_user,
            ));
            if session.domain_rotation_status(caller, rotate_op).is_err() {
                let kernel = session.kernel()?;
                let authority = kernel.authority(domain)?;
                let base = authority.current_control()?;
                let seal = kernel.current_seal_index(caller, domain)?;
                session.prepare_domain_rotation_with_stored_key(
                    caller,
                    rotate_op,
                    DomainRotationIntent {
                        domain,
                        base,
                        profile,
                        nonce: rotate_nonce,
                        seal,
                    },
                    entropy,
                )?;
            }
            let target_phase = session.domain_rotation_status(caller, rotate_op)?.phase;
            match session.advance_domain_rotation_with_stored_keys(caller, rotate_op, entropy) {
                Ok(_) => {}
                Err(IntentError::Rule(RuleError::StaleGeneration))
                    if session
                        .kernel()?
                        .authority(domain)?
                        .qualified_phase()
                        .is_ok_and(|p| p >= target_phase)
                        && session.open_crypto_ready(caller, domain).is_ok() => {}
                Err(error) => return Err(error),
            }
        }
    }

    if let (
        RefreshMode::MemberActive {
            grant_prior_history: true,
        },
        Some(user_ctrl),
    ) = (mode, target_user_control)
    {
        let policies = session
            .kernel()?
            .authority(domain)?
            .selected_phase_key_policies()?;
        if let Some((_, prior_policies)) = policies.split_last() {
            for policy in prior_policies.iter().copied() {
                if session
                    .kernel()?
                    .authority(domain)?
                    .has_settled_history_grant(policy, target_user, user_ctrl)
                {
                    continue;
                }
                let grant_op = OperationId::from_bytes(derive_id(
                    "noosalt-refresh-grant-op-v1",
                    trigger,
                    domain,
                    Some(policy),
                    target_user,
                ));
                let grant_nonce = IntentNonce::from_bytes(derive_id(
                    "noosalt-refresh-grant-nonce-v1",
                    trigger,
                    domain,
                    Some(policy),
                    target_user,
                ));
                if session.history_key_grant_status(caller, grant_op).is_err() {
                    let targets = CanonicalSet::new(vec![target_user]);
                    let plan = match session.kernel()?.plan_history_key_grant(
                        caller,
                        domain,
                        policy,
                        &targets,
                        grant_nonce,
                    ) {
                        Ok(plan) => plan,
                        Err(RuleError::NotAuthorized | RuleError::WaitingKeys) => continue,
                        Err(error) => return Err(error.into()),
                    };
                    let seal = session.kernel()?.current_seal_index(caller, domain)?;
                    match session.prepare_history_key_grant_with_stored_keys(
                        caller,
                        grant_op,
                        HistoryKeyGrantIntent { plan, seal },
                        entropy,
                    ) {
                        Ok(_) => {}
                        Err(IntentError::UnknownPhaseSecret) => continue,
                        Err(error) => return Err(error),
                    }
                }
                let grant_status = session.history_key_grant_status(caller, grant_op)?;
                match session.advance_history_key_grant_with_stored_key(caller, grant_op, entropy) {
                    Ok(_) => {}
                    Err(IntentError::Rule(RuleError::StaleGeneration))
                        if session
                            .kernel()?
                            .authority(domain)?
                            .has_settled_history_grant(policy, target_user, user_ctrl)
                            || session.kernel()?.authority(domain)?.current_control()?
                                != grant_status.base => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn refresh_user_domains_on_local_host<R: Repository>(
    session: &mut ResourceSession<R>,
    caller: &Caller,
    target_user: UserId,
    profile: ProtocolProfileId,
    grant_prior_history: bool,
    trigger: ObjectId,
    entropy: &mut impl EntropySource,
) -> Result<(), IntentError> {
    let domain_ids = session.kernel()?.domain_ids();
    for domain in domain_ids {
        let has_phases = session.kernel()?.authority(domain).is_ok_and(|auth| {
            !auth
                .selected_phase_key_policies()
                .unwrap_or_default()
                .is_empty()
        });
        if !has_phases {
            continue;
        }
        refresh_domain_for_member(
            session,
            caller,
            domain,
            profile,
            target_user,
            RefreshMode::MemberActive {
                grant_prior_history,
            },
            trigger,
            entropy,
        )?;
    }
    Ok(())
}

impl<R: Repository> ResourceSession<R> {
    pub(crate) fn build_optional_phase_access_grant(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        user: UserId,
        include_history: bool,
        nonce: IntentNonce,
        entropy: &mut impl EntropySource,
    ) -> Result<Option<Box<PhaseAccessGrant>>, IntentError> {
        if !include_history {
            return Ok(None);
        }
        let kernel = self.kernel()?;
        let authority = kernel.authority(domain)?;
        if authority.status() != ControlStatus::Ready {
            return Ok(None);
        }
        let Ok(phase_handle) = kernel.open_phase_secret_handle(caller, domain) else {
            return Ok(None);
        };
        let Ok(binding) = kernel.phase_secret_binding(&phase_handle).cloned() else {
            return Ok(None);
        };
        let index_binding = authority.domain_index_binding();
        let Some(phase_secret) = StoredPhaseSecret::load(&self.store, &binding)? else {
            return Ok(None);
        };
        let Some(index_key) = StoredDomainIndexKey::load(&self.store, index_binding)? else {
            return Ok(None);
        };
        match kernel.prepare_phase_access_grant(
            caller,
            domain,
            user,
            nonce,
            &phase_secret.secret,
            &index_key.key,
            entropy,
        ) {
            Ok(pg) => Ok(Some(Box::new(pg))),
            Err(RuleError::NotAuthorized | RuleError::WaitingKeys | RuleError::StaleGeneration) => {
                Ok(None)
            }
            Err(err) => Err(err.into()),
        }
    }
}
