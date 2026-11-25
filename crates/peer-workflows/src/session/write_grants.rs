use protocol_crypto::{CeremonySecret, EntropySource};
use protocol_types::local::RecordRevision;
use protocol_types::{
    AccessDomainId, InvitationId, ProtocolProfileId, ResourceId, ResourceKind, ResourceRef,
    ResourceWritePolicy, UserId,
};
use replica_kernel::files::ResourceMetadata;
use replica_kernel::repository::Repository;
use replica_kernel::{Caller, ControlStatus, RuleError, SignedGrantV1};

use super::ResourceSession;
use crate::IntentError;
use crate::journal::{SessionEntry, SessionEvent};
use crate::write_grants::{
    StoredWriteResourceGrant, WriteResourceGrantEvent, WriteResourceGrantSummary,
};

impl<R: Repository> ResourceSession<R> {
    pub(super) fn confirm_replayed_write_grant(
        &self,
        entry: &SessionEntry,
    ) -> Result<(), IntentError> {
        let SessionEvent::WriteResourceGrant(WriteResourceGrantEvent::Store { grant_id, .. }) =
            &entry.event
        else {
            return Ok(());
        };
        let key = StoredWriteResourceGrant::key(&self.store, *grant_id)?;
        let (revision, fingerprint) = entry
            .effects
            .get(&key)
            .ok_or(IntentError::InvalidSessionState)?;
        if *revision != RecordRevision::FIRST {
            return Err(IntentError::InvalidSessionState);
        }
        self.store.verify_effect(key, *revision, *fingerprint)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn issue_write_resource_grant(
        &mut self,
        caller: &Caller,
        domain: AccessDomainId,
        resource: ResourceId,
        grantee: UserId,
        grant_id: InvitationId,
        protocol_profile: ProtocolProfileId,
        expires_at_unix_secs: Option<u64>,
        entropy: &mut impl EntropySource,
    ) -> Result<SignedGrantV1, IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        if self.write_grants.contains(grant_id) {
            return Err(IntentError::InvitationConflict);
        }
        let (subject, issuer_ref, domain_genesis) = {
            let kernel = self.kernel()?;
            let subject = kernel.caller_subject(caller)?;
            let identity = kernel.identity(subject.user)?;
            if identity.status() == ControlStatus::Fork {
                return Err(RuleError::ControlFork.into());
            }
            let device = identity.current_device(subject.device)?;
            let authority = kernel.authority(domain)?;
            if authority.status() != ControlStatus::Ready {
                return Err(RuleError::ControlFork.into());
            }
            let role = authority.current_role(subject.user)?;
            if !role.is_manager_or_owner() {
                return Err(RuleError::NotAuthorized.into());
            }
            (
                subject,
                device.reference(),
                authority.domain_index_binding().genesis,
            )
        };
        let signer = self.local_device_key(subject)?;
        let secret = CeremonySecret::generate(entropy)?;
        let grant = SignedGrantV1::sign_write_resource(
            grant_id,
            protocol_profile,
            issuer_ref,
            secret.ticket_public_key(),
            expires_at_unix_secs,
            domain,
            domain_genesis,
            resource,
            grantee,
            &signer,
        )?;
        grant.verify_signature()?;
        let stored = StoredWriteResourceGrant {
            grant: grant.clone(),
        };
        let write = stored.save_write(&self.store, entropy)?;
        let event = WriteResourceGrantEvent::Store {
            grant_id,
            domain,
            resource,
            grantee,
        };
        self.write_grants.apply(&event, &self.kernel)?;
        self.persist_event(
            SessionEvent::WriteResourceGrant(event),
            vec![write],
            entropy,
        )?;
        Ok(grant)
    }

    pub fn import_write_resource_grant(
        &mut self,
        caller: &Caller,
        grant: SignedGrantV1,
        entropy: &mut impl EntropySource,
    ) -> Result<WriteResourceGrantSummary, IntentError> {
        self.check_ready()?;
        if self.locked {
            return Err(RuleError::Locked.into());
        }
        grant.verify_signature()?;
        let Some(action) = grant.write_resource() else {
            return Err(RuleError::InvalidChange.into());
        };
        let revoked = {
            let kernel = self.kernel()?;
            let subject = kernel.caller_subject(caller)?;
            let authority = kernel.authority(action.domain)?;
            authority.can_read_content(subject.user)?;
            if authority.domain_index_binding().genesis != action.domain_genesis {
                return Err(RuleError::WrongScope.into());
            }
            if action.grantee != subject.user
                && !authority
                    .current_role(subject.user)
                    .is_ok_and(|role| role.is_manager_or_owner())
            {
                return Err(RuleError::NotAuthorized.into());
            }
            authority.revoked_write_grants()?.contains(&grant.grant_id)
        };
        if self.write_grants.contains(grant.grant_id) {
            let existing = StoredWriteResourceGrant::load(&self.store, grant.grant_id)?
                .ok_or(IntentError::InvalidSessionState)?;
            if existing.grant != grant {
                return Err(IntentError::InvitationConflict);
            }
            return Ok(WriteResourceGrantSummary {
                grant_id: grant.grant_id,
                domain: action.domain,
                resource: action.resource,
                issuer: grant.issuer.subject,
                grantee: action.grantee,
                expires_at_unix_secs: grant.expires_at_unix_secs,
                revoked,
                expired: false,
            });
        }
        let stored = StoredWriteResourceGrant {
            grant: grant.clone(),
        };
        let write = stored.save_write(&self.store, entropy)?;
        let event = WriteResourceGrantEvent::Store {
            grant_id: grant.grant_id,
            domain: action.domain,
            resource: action.resource,
            grantee: action.grantee,
        };
        self.write_grants.apply(&event, &self.kernel)?;
        self.persist_event(
            SessionEvent::WriteResourceGrant(event),
            vec![write],
            entropy,
        )?;
        Ok(WriteResourceGrantSummary {
            grant_id: grant.grant_id,
            domain: action.domain,
            resource: action.resource,
            issuer: grant.issuer.subject,
            grantee: action.grantee,
            expires_at_unix_secs: grant.expires_at_unix_secs,
            revoked,
            expired: false,
        })
    }

    pub fn list_write_resource_grants(
        &self,
        caller: &Caller,
        domain: AccessDomainId,
        now_unix_secs: u64,
    ) -> Result<Vec<WriteResourceGrantSummary>, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        let authority = kernel.authority(domain)?;
        authority.can_read_content(subject.user)?;
        let is_manager = authority
            .current_role(subject.user)
            .is_ok_and(|role| role.is_manager_or_owner());
        let revoked_set = authority.revoked_write_grants()?;
        let ids = self.write_grants.grant_ids_for_domain(domain);
        let mut out = Vec::with_capacity(ids.len());
        for grant_id in ids {
            let Some(stored) = StoredWriteResourceGrant::load(&self.store, grant_id)? else {
                return Err(IntentError::InvalidSessionState);
            };
            let Some(action) = stored.grant.write_resource() else {
                continue;
            };
            if !is_manager && action.grantee != subject.user {
                continue;
            }
            out.push(WriteResourceGrantSummary {
                grant_id,
                domain: action.domain,
                resource: action.resource,
                issuer: stored.grant.issuer.subject,
                grantee: action.grantee,
                expires_at_unix_secs: stored.grant.expires_at_unix_secs,
                revoked: revoked_set.contains(&grant_id),
                expired: stored
                    .grant
                    .expires_at_unix_secs
                    .is_some_and(|exp| now_unix_secs > exp),
            });
        }
        Ok(out)
    }

    pub fn resolve_write_grant_for(
        &self,
        caller: &Caller,
        target: ResourceRef,
    ) -> Result<Option<SignedGrantV1>, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        let ids = self
            .write_grants
            .grant_ids_for(target.domain, target.resource, subject.user);
        for grant_id in ids {
            let Some(stored) = StoredWriteResourceGrant::load(&self.store, grant_id)? else {
                return Err(IntentError::InvalidSessionState);
            };
            if kernel
                .check_write_resource_grant(caller, target, &stored.grant)
                .is_ok()
            {
                return Ok(Some(stored.grant));
            }
        }
        Ok(None)
    }

    pub fn resolve_needed_write_grant(
        &self,
        caller: &Caller,
        target: ResourceRef,
    ) -> Result<Option<SignedGrantV1>, IntentError> {
        let kernel = self.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        if self
            .write_grants
            .grant_ids_for(target.domain, target.resource, subject.user)
            .is_empty()
        {
            return Ok(None);
        }
        let authority = kernel.authority(target.domain)?;
        let role = authority.member_role(subject.user)?;
        if role.is_some_and(|r| r.is_manager_or_owner()) {
            return Ok(None);
        }
        let direct_allowed = if role.is_some_and(|r| r.can_edit()) {
            if let Ok(handle) = kernel.open_read(caller, target.domain, target.resource, &[]) {
                match kernel.resource_kind(&handle)? {
                    Some(ResourceKind::Directory) => {
                        let (view, _) = kernel.directory_snapshot(&handle)?;
                        match view.write_policy() {
                            ResourceWritePolicy::DomainEditors => true,
                            ResourceWritePolicy::ManagersOnly => false,
                            ResourceWritePolicy::AuthorOnly => view.creator() == Some(subject.user),
                            ResourceWritePolicy::Group(group) => authority
                                .groups()?
                                .get(&group)
                                .is_some_and(|members| members.contains(&subject.user)),
                        }
                    }
                    Some(ResourceKind::File) => {
                        let history = kernel.file_history(&handle)?;
                        if let Some(genesis_id) = history.versions().first().copied() {
                            let genesis = kernel.read_fact(&handle, genesis_id)?;
                            let policy = match &genesis.body().metadata {
                                ResourceMetadata::File(ver) => ver
                                    .write_policy
                                    .unwrap_or(ResourceWritePolicy::DomainEditors),
                                _ => ResourceWritePolicy::DomainEditors,
                            };
                            match policy {
                                ResourceWritePolicy::DomainEditors => true,
                                ResourceWritePolicy::ManagersOnly => false,
                                ResourceWritePolicy::AuthorOnly => {
                                    genesis.body().author.subject.user == subject.user
                                }
                                ResourceWritePolicy::Group(group) => authority
                                    .groups()?
                                    .get(&group)
                                    .is_some_and(|members| members.contains(&subject.user)),
                            }
                        } else {
                            true
                        }
                    }
                    Some(ResourceKind::AppendLog) => {
                        if let Some((policy, creator)) = kernel.resource_write_policy(&handle)? {
                            match policy {
                                ResourceWritePolicy::DomainEditors => true,
                                ResourceWritePolicy::ManagersOnly => false,
                                ResourceWritePolicy::AuthorOnly => creator == subject.user,
                                ResourceWritePolicy::Group(group) => authority
                                    .groups()?
                                    .get(&group)
                                    .is_some_and(|members| members.contains(&subject.user)),
                            }
                        } else {
                            true
                        }
                    }
                    None => true,
                }
            } else {
                true
            }
        } else {
            false
        };
        if direct_allowed {
            Ok(None)
        } else {
            self.resolve_write_grant_for(caller, target)
        }
    }
}
