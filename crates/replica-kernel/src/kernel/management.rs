use protocol_crypto::ManagementSigner;
use protocol_types::control::ControlScope;
use protocol_types::{AccessDomainId, ManagementKeyId, ObjectId};

use super::{Caller, Kernel};
use crate::authority::{Authority, DomainChange, DomainProposal};
use crate::identity::{DeviceChanges, VerifiedDevice};
use crate::{ControlRecord, DeviceRef, Request, RuleError, SignedRequest, Subject};

pub(super) struct ControlDevices {
    pub requester: VerifiedDevice,
    pub host: VerifiedDevice,
    pub next_host: Option<VerifiedDevice>,
}

impl Kernel {
    /// Sign only at the current local management frontier. This is an isolated
    /// candidate: ordinary control admission still validates the full action,
    /// and a host must durably commit it before exposing its signature.
    pub fn sign_user_control_candidate(
        &self,
        caller: &Caller,
        request: SignedRequest<DeviceChanges>,
        signer: &impl ManagementSigner,
    ) -> Result<ControlRecord<DeviceChanges>, RuleError> {
        let ControlScope::User(user) = request.body.scope else {
            return Err(RuleError::WrongScope);
        };
        let host = self.management_host(
            caller,
            request.body.scope,
            request.body.predecessor_id(),
            request.body.term,
            signer,
        )?;
        self.identity(user)?
            .validate_control_request(&request, host)?;
        ControlRecord::sign(request, host, signer)
    }

    /// Same preparation boundary as user control; this never completes a seal
    /// or establishes durable key readiness for a domain transition.
    pub fn sign_domain_control_candidate(
        &self,
        caller: &Caller,
        request: SignedRequest<DomainProposal>,
        signer: &impl ManagementSigner,
    ) -> Result<ControlRecord<DomainProposal>, RuleError> {
        let ControlScope::Domain(_) = request.body.scope else {
            return Err(RuleError::WrongScope);
        };
        let host = self.management_host(
            caller,
            request.body.scope,
            request.body.predecessor_id(),
            request.body.term,
            signer,
        )?;
        self.validate_domain_control_preparation(&request, host)?;
        ControlRecord::sign(request, host, signer)
    }

    /// Reverify a private request at its original local journal frontier. This
    /// restores no Caller, management signature, seal or output capability.
    pub fn check_domain_control_preparation(
        &self,
        subject: Subject,
        request: &SignedRequest<DomainProposal>,
    ) -> Result<(), RuleError> {
        if self.locked {
            return Err(RuleError::Locked);
        }
        let host = self.current_subject(subject)?.reference();
        self.management_key_at_frontier(
            subject,
            request.body.scope,
            request.body.predecessor_id(),
            request.body.term,
        )?;
        self.validate_domain_control_preparation(request, host)
    }

    fn validate_domain_control_preparation(
        &self,
        request: &SignedRequest<DomainProposal>,
        host: DeviceRef,
    ) -> Result<(), RuleError> {
        let ControlScope::Domain(domain) = request.body.scope else {
            return Err(RuleError::WrongScope);
        };
        let devices = self.domain_control_devices(domain, &request.body, host)?;
        self.authority(domain)?.validate_control_request(
            request,
            host,
            &devices.requester,
            &devices.host,
            devices.next_host.as_ref(),
        )?;
        // Original historical evidence keeps its cuts; new local signatures
        // must use every selected recipient frontier known now.
        match &request.body.action.change {
            DomainChange::RotateSecret { distribution } => {
                self.require_exact_current_key_distribution_recipients(domain, distribution)?
            }
            DomainChange::GrantHistory { grant } => {
                self.require_exact_current_recipients(&grant.plan.recipients)?
            }
            DomainChange::AdmitMemberWithGrant {
                grant, phase_grant, ..
            } => {
                self.current_bound(grant.issuer)?;
                if let Some(pg) = phase_grant {
                    self.require_exact_current_recipients(&pg.plan)?;
                }
            }
            DomainChange::GrantPhaseAccess { grant } => {
                self.require_exact_current_recipients(&grant.plan)?;
            }
            _ => {}
        }
        Ok(())
    }

    pub(super) fn domain_control_devices(
        &self,
        domain: AccessDomainId,
        request: &Request<DomainProposal>,
        host: DeviceRef,
    ) -> Result<ControlDevices, RuleError> {
        self.domain_control_devices_at(self.authority(domain)?, request, host)
    }

    pub(super) fn domain_control_devices_at(
        &self,
        authority: &Authority,
        request: &Request<DomainProposal>,
        host: DeviceRef,
    ) -> Result<ControlDevices, RuleError> {
        let requester = self.current_bound(request.requester)?;
        let host = self
            .current_bound(host)
            .map_err(|_| RuleError::ManagementHostUnavailable)?;
        let next_host = request
            .action
            .change
            .next_host()
            .map(|reference| self.current_bound(reference))
            .transpose()?;
        if let DomainChange::RotateSecret { distribution } = &request.action.change {
            self.validate_key_distribution_at(authority, distribution)?;
        }
        if let DomainChange::GrantHistory { grant } = &request.action.change {
            self.validate_history_key_grant(authority.domain(), grant)?;
        }
        if let DomainChange::AdmitMemberWithGrant {
            grant,
            user,
            phase_grant,
        } = &request.action.change
        {
            self.identity(grant.issuer.subject.user)?
                .historical_device(grant.issuer)?;
            grant.verify_signature()?;
            if let Some(pg) = phase_grant {
                self.validate_phase_access_grant_at(authority, *user, pg)?;
            }
        }
        if let DomainChange::GrantPhaseAccess { grant } = &request.action.change {
            let (&target_user, _) = grant
                .plan
                .identities
                .iter()
                .next()
                .ok_or(RuleError::RecipientsMismatch)?;
            if !authority.has_member_at(grant.plan.base, target_user)? {
                return Err(RuleError::NotAuthorized);
            }
            self.validate_phase_access_grant_at(authority, target_user, grant)?;
        }
        Ok(ControlDevices {
            requester,
            host,
            next_host,
        })
    }

    fn management_host(
        &self,
        caller: &Caller,
        scope: ControlScope,
        predecessor: ObjectId,
        term: u64,
        signer: &impl ManagementSigner,
    ) -> Result<DeviceRef, RuleError> {
        let expected = self.management_key_for_request(caller, scope, predecessor, term)?;
        if expected != signer.public_key() {
            return Err(RuleError::NotAuthorized);
        }
        if signer.scope() != scope {
            return Err(RuleError::WrongScope);
        }
        Ok(self.current_subject(caller.subject)?.reference())
    }

    /// Select only this current host's exact key before private-key storage
    /// access. This is not permission to sign an unchecked request or publish.
    pub fn management_key_for_request(
        &self,
        caller: &Caller,
        scope: ControlScope,
        predecessor: ObjectId,
        term: u64,
    ) -> Result<ManagementKeyId, RuleError> {
        self.check_caller(caller)?;
        self.management_key_at_frontier(caller.subject, scope, predecessor, term)
    }

    fn management_key_at_frontier(
        &self,
        subject: Subject,
        scope: ControlScope,
        predecessor: ObjectId,
        term: u64,
    ) -> Result<ManagementKeyId, RuleError> {
        let (frontier, appointment) = match scope {
            ControlScope::User(user) => {
                let identity = self.identity(user)?;
                (identity.current_control()?.object_id(), identity.manager()?)
            }
            ControlScope::Domain(domain) => {
                let authority = self.authority(domain)?;
                (
                    authority.current_control()?.object_id(),
                    authority.manager()?,
                )
            }
        };
        if predecessor != frontier {
            return Err(RuleError::StaleGeneration);
        }
        if term != appointment.term {
            return Err(RuleError::WrongTerm);
        }
        if appointment.host != subject {
            return Err(RuleError::NotAuthorized);
        }
        Ok(appointment.public_key)
    }
}
