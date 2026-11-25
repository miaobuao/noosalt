use std::collections::BTreeSet;
use std::net::SocketAddr;

use iroh::TransportAddr;
use n0_future::task::{AbortOnDropHandle, spawn};
use n0_future::time::sleep;
use peer_transport::{RecoveryControlFetchProgress, TransportError};
use peer_workflows::{
    ApproverPairingStatus, ClaimerInvitationPhase, ClaimerInvitationRecord,
    ClaimerInvitationStatus, DomainGrantSummary, EnrolleePairingPhase, EnrolleePairingStatus,
    FileProtectionStatus, IntentError, KeyHostInteraction, LocalCustodySpec, LocalCustodyStatus,
    OutboxExecution, PendingCustodyTask, ProductError, RecoveryTargetSpec, RecoveryTargetStatus,
    StoreKeyHost,
};
use protocol_types::{
    AccessDomainId, BackupId, EndpointId, FileVersionId, InvitationId, LocalStoreId, OperationId,
    PairingCeremonyId, RecoveryTargetId, ResourceRef, SpaceId,
};
use replica_kernel::authority::{DomainProposal, Role};
use replica_kernel::replication::{DomainInvitationV1, PairingOfferV1};
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use replica_kernel::{ControlRecord, GrantAudience, RuleError, Subject};

use super::RuntimeHandle;
use super::lifecycle::run_keyhost_blocking;
use super::state::{RuntimeState, wait_for_shutdown};
use super::types::{HANDSHAKE_TIMEOUT, RuntimeError, current_unix_secs};
use crate::cursor::ProductEvent;
use crate::gossip::SyncHintKind;
use crate::sync;

impl<R: InstallationRepository + Send + 'static, O: ObjectRepository + Send + 'static>
    RuntimeHandle<R, O>
{
    pub async fn unlock_enrollee_pairing<K: StoreKeyHost + Send + 'static>(
        &self,
        mut key_host: K,
        interaction: KeyHostInteraction,
    ) -> Result<(K, EnrolleePairingStatus), (Option<K>, RuntimeError)> {
        let attempt = match self.inner.with_state(|state| {
            Ok(state
                .host_mut()?
                .host_mut()
                .begin_enrollee_pairing_unlock()?)
        }) {
            Ok(attempt) => attempt,
            Err(err) => return Err((Some(key_host), err)),
        };

        let store_id = attempt.store_id();
        let (key_host, unseal_res) = match run_keyhost_blocking(move || {
            let res = key_host.unseal(store_id, interaction);
            (key_host, res)
        })
        .await
        {
            Ok(res) => res,
            Err(err) => {
                self.inner.update_state_if_active(|state| {
                    if let Ok(host) = state.host_mut() {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "rollback cleanup of pending pairing unlock while returning primary error"
                        )]
                        let _ = host.host_mut().cancel_enrollee_pairing_unlock(&attempt);
                    }
                });
                return Err((None, err));
            }
        };

        let key = match unseal_res {
            Ok(key) => key,
            Err(err) => {
                self.inner.update_state_if_active(|state| {
                    if let Ok(host) = state.host_mut() {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "rollback cleanup of pending pairing unlock while returning unseal error"
                        )]
                        let _ = host.host_mut().cancel_enrollee_pairing_unlock(&attempt);
                    }
                });
                return Err((Some(key_host), err.into()));
            }
        };

        let local_ep = self.endpoint_id();
        let res = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                sync_state,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let status = host
                .host_mut()
                .complete_protected_enrollee_pairing_unlock(attempt, key, entropy)?;
            if status.phase == EnrolleePairingPhase::Enrolled {
                let authed = host.reauthenticate_caller()?;
                sync_state.bump_epoch();
                events.append(ProductEvent::HostChanged {
                    lock_state: host.lock_state(),
                    subject: Some(authed),
                });
                state.hydrate_pending_invitations();
                state.collect_sync_peers(local_ep);
            }
            Ok(status)
        });
        self.inner.reconcile_gossip_topics();
        if res
            .as_ref()
            .is_ok_and(|st| st.phase == EnrolleePairingPhase::Enrolled)
        {
            self.inner.notify_user_gossip();
        }
        self.inner.work_notify.notify_one();
        match res {
            Ok(status) => Ok((key_host, status)),
            Err(err) => Err((Some(key_host), err)),
        }
    }

    pub fn create_pairing_offer(&self) -> Result<PairingOfferV1, RuntimeError> {
        let local_ep = self.endpoint_id();
        self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let offer = host.create_pairing_offer(profile, local_ep, entropy)?;
            events.append(ProductEvent::PairingUpdated {
                ceremony: offer.ceremony,
            });
            Ok(offer)
        })
    }

    pub fn list_approver_pairings(&self) -> Result<Vec<ApproverPairingStatus>, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.approver_pairings()?))
    }

    pub async fn list_approver_pairings_committed(
        &self,
    ) -> Result<Vec<ApproverPairingStatus>, RuntimeError> {
        self.inner
            .with_committed_state_blocking(|state| Ok(state.host_mut()?.approver_pairings()?))
            .await
    }

    pub fn approve_pairing(
        &self,
        ceremony: PairingCeremonyId,
    ) -> Result<ApproverPairingStatus, RuntimeError> {
        let local_ep = self.endpoint_id();
        let status = self.inner.with_state(|state| {
            let nonce = state.next_nonce()?;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let st = host.approve_pairing_ceremony(ceremony, nonce, entropy)?;
            events.append(ProductEvent::PairingUpdated { ceremony });
            state.collect_sync_peers(local_ep);
            Ok(st)
        })?;
        self.inner.reconcile_gossip_topics();
        self.inner.notify_user_gossip();
        self.inner.work_notify.notify_one();
        Ok(status)
    }

    pub fn reject_pairing(
        &self,
        ceremony: PairingCeremonyId,
    ) -> Result<ApproverPairingStatus, RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let st = host.reject_pairing_ceremony(ceremony, entropy)?;
            events.append(ProductEvent::PairingUpdated { ceremony });
            Ok(st)
        })?;
        self.inner.work_notify.notify_one();
        Ok(out)
    }

    pub fn dismiss_pairing(&self, ceremony: PairingCeremonyId) -> Result<(), RuntimeError> {
        self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            host.dismiss_pairing_ceremony(ceremony, entropy)?;
            events.append(ProductEvent::PairingUpdated { ceremony });
            Ok(())
        })?;
        self.inner.work_notify.notify_one();
        Ok(())
    }

    pub async fn reset_enrollee_pairing(&self) -> Result<(), RuntimeError> {
        if let Some((_, mut conn, watch)) = self.inner.enrollee_conn.lock().await.take() {
            conn.close();
            drop(conn);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "watcher join completes cleanup after closing enrollee connection"
            )]
            let _ = watch.await;
        }
        self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            if let Some(ceremony) = host.reset_enrollee_pairing(entropy)? {
                events.append(ProductEvent::PairingUpdated { ceremony });
            }
            events.append(ProductEvent::HostChanged {
                lock_state: host.lock_state(),
                subject: host.status().subject,
            });
            Ok(())
        })?;
        self.inner.work_notify.notify_one();
        Ok(())
    }

    pub fn enrollee_pairing_status(&self) -> Result<Option<EnrolleePairingStatus>, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host()?.enrollee_pairing_status()?))
    }

    pub async fn enrollee_pairing_status_committed(
        &self,
    ) -> Result<Option<EnrolleePairingStatus>, RuntimeError> {
        self.inner
            .with_committed_state(|state| Ok(state.host()?.enrollee_pairing_status()?))
            .await
    }

    pub async fn join_pairing(
        &self,
        offer: PairingOfferV1,
        approver_addrs: Vec<SocketAddr>,
    ) -> Result<EnrolleePairingStatus, RuntimeError> {
        self.join_pairing_transport(
            offer,
            approver_addrs.into_iter().map(TransportAddr::Ip).collect(),
        )
        .await
    }

    pub async fn join_pairing_transport(
        &self,
        offer: PairingOfferV1,
        approver_addrs: Vec<TransportAddr>,
    ) -> Result<EnrolleePairingStatus, RuntimeError> {
        let local_ep = self.endpoint_id();
        let approver_ep = offer.approver_endpoint;
        self.inner.with_state(|state| {
            for addr in approver_addrs {
                state.record_peer_hint(approver_ep, addr);
            }
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let st = host.begin_enrollee_pairing(&offer, local_ep, entropy)?;
            events.append(ProductEvent::PairingUpdated {
                ceremony: st.ceremony,
            });
            Ok::<_, RuntimeError>(())
        })?;

        #[expect(
            clippy::let_underscore_must_use,
            reason = "opportunistic immediate poll; background sync loop retries on transient failure"
        )]
        let _ = sync::poll_enrollee_once(&self.inner, approver_ep).await;
        self.inner.work_notify.notify_one();
        self.inner.with_state(|state| {
            state
                .host()?
                .enrollee_pairing_status()?
                .ok_or(RuntimeError::Product(ProductError::Intent(
                    IntentError::UnknownPairingCeremony,
                )))
        })
    }

    pub fn create_space_invitation(
        &self,
        space: SpaceId,
        role: Role,
        include_history: bool,
        audience: GrantAudience,
        expires_at_unix_secs: Option<u64>,
    ) -> Result<DomainInvitationV1, RuntimeError> {
        let local_ep = self.endpoint_id();
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let inv = host.create_space_invitation(
                profile,
                space,
                role,
                include_history,
                audience,
                expires_at_unix_secs,
                local_ep,
                entropy,
            )?;
            let admit =
                inv.grant
                    .admit_member()
                    .ok_or(RuntimeError::Product(ProductError::Rule(
                        RuleError::InvalidChange,
                    )))?;
            events.append(ProductEvent::InvitationUpdated {
                invitation: inv.grant.grant_id,
                domain: admit.domain,
                space: admit.space,
            });
            Ok(inv)
        })?;
        self.inner.notify_sync_work();
        Ok(out)
    }

    pub fn create_domain_invitation(
        &self,
        domain: AccessDomainId,
        role: Role,
        include_history: bool,
        audience: GrantAudience,
        expires_at_unix_secs: Option<u64>,
    ) -> Result<DomainInvitationV1, RuntimeError> {
        let local_ep = self.endpoint_id();
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let inv = host.create_domain_invitation(
                profile,
                domain,
                role,
                include_history,
                audience,
                expires_at_unix_secs,
                local_ep,
                entropy,
            )?;
            let admit =
                inv.grant
                    .admit_member()
                    .ok_or(RuntimeError::Product(ProductError::Rule(
                        RuleError::InvalidChange,
                    )))?;
            events.append(ProductEvent::InvitationUpdated {
                invitation: inv.grant.grant_id,
                domain: admit.domain,
                space: admit.space,
            });
            Ok(inv)
        })?;
        self.inner.notify_sync_work();
        Ok(out)
    }

    pub fn domain_host_and_manager_entrypoints(
        &self,
        domain: AccessDomainId,
        limit: usize,
    ) -> Result<Vec<(EndpointId, Vec<TransportAddr>)>, RuntimeError> {
        let local_ep = self.endpoint_id();
        self.inner.with_state(|state| {
            let kernel = state.session()?.kernel()?;
            let authority = kernel.authority(domain)?;
            let roles = authority.member_roles()?;
            let mut candidates = Vec::new();
            let mut seen = BTreeSet::new();

            if let Some((&owner_user, _)) = roles.iter().find(|(_, r)| matches!(r, Role::Owner))
                && let Ok(owner_id) = kernel.identity(owner_user)
            {
                if let Ok(manager) = owner_id.manager()
                    && let Ok(dev) = owner_id.current_device(manager.host.device)
                {
                    let ep = dev.registration().endpoint;
                    if ep != local_ep && seen.insert(ep) {
                        candidates.push(ep);
                    }
                }
                if let Ok(devs) = owner_id.all_devices() {
                    for (reg, is_retired) in devs {
                        if !is_retired && reg.endpoint != local_ep && seen.insert(reg.endpoint) {
                            candidates.push(reg.endpoint);
                        }
                    }
                }
            }

            for (user, role) in roles {
                if !matches!(role, Role::Manager { .. }) {
                    continue;
                }
                if let Ok(id) = kernel.identity(user) {
                    if let Ok(manager) = id.manager()
                        && let Ok(dev) = id.current_device(manager.host.device)
                    {
                        let ep = dev.registration().endpoint;
                        if ep != local_ep && seen.insert(ep) {
                            candidates.push(ep);
                        }
                    }
                    if let Ok(devs) = id.all_devices() {
                        for (reg, is_retired) in devs {
                            if !is_retired && reg.endpoint != local_ep && seen.insert(reg.endpoint)
                            {
                                candidates.push(reg.endpoint);
                            }
                        }
                    }
                }
            }

            let mut out = Vec::new();
            for ep in candidates {
                if out.len() >= limit {
                    break;
                }
                if let Some(addrs) = state.peer_addrs.get(&ep)
                    && !addrs.is_empty()
                {
                    out.push((ep, addrs.iter().cloned().collect()));
                }
            }
            Ok(out)
        })
    }

    pub fn list_domain_grants(
        &self,
        domain: AccessDomainId,
    ) -> Result<Vec<DomainGrantSummary>, RuntimeError> {
        let now = current_unix_secs();
        self.inner.with_committed_state_now(|state| {
            Ok(state.host_mut()?.list_domain_grants(domain, now)?)
        })
    }

    pub async fn list_domain_grants_committed(
        &self,
        domain: AccessDomainId,
    ) -> Result<Vec<DomainGrantSummary>, RuntimeError> {
        let now = current_unix_secs();
        self.inner
            .with_committed_state_blocking(move |state| {
                Ok(state.host_mut()?.list_domain_grants(domain, now)?)
            })
            .await
    }

    pub fn revoke_domain_grant(
        &self,
        domain: AccessDomainId,
        grant_id: InvitationId,
    ) -> Result<OutboxExecution<ControlRecord<DomainProposal>>, RuntimeError> {
        let local_ep = self.endpoint_id();
        let out = self.inner.with_state(|state| {
            let nonce = state.next_nonce()?;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let outcome = host.revoke_domain_grant(domain, grant_id, nonce, entropy)?;
            match &outcome {
                OutboxExecution::Executed(_) => {
                    events.append(ProductEvent::DomainConverged {
                        domain,
                        deferred_seals: Vec::new(),
                    });
                    events.append(ProductEvent::OperationUpdated {
                        operation: OperationId::for_grant_revocation(domain, grant_id),
                        domain: Some(domain),
                        space: None,
                        resource: None,
                    });
                }
                OutboxExecution::Queued(status) => {
                    events.append(ProductEvent::OutboxUpdated {
                        operation: status.id,
                        phase: status.phase.clone(),
                    });
                }
            }
            events.append(ProductEvent::InvitationUpdated {
                invitation: grant_id,
                domain,
                space: None,
            });
            state.collect_sync_peers(local_ep);
            Ok(outcome)
        })?;
        self.inner.reconcile_gossip_topics();
        if matches!(out, OutboxExecution::Executed(_)) {
            self.inner.evict_unauthorized_peers(domain);
            self.inner
                .notify_domain_gossip(domain, SyncHintKind::DomainControlUpdated);
        }
        self.inner.work_notify.notify_one();
        Ok(out)
    }

    pub fn list_pending_invitations(&self) -> Result<Vec<ClaimerInvitationRecord>, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.list_claimer_invitations()?))
    }

    pub async fn list_pending_invitations_committed(
        &self,
    ) -> Result<Vec<ClaimerInvitationRecord>, RuntimeError> {
        self.inner
            .with_committed_state_blocking(|state| {
                Ok(state.host_mut()?.list_claimer_invitations()?)
            })
            .await
    }

    pub fn cancel_pending_invitation(&self, invitation: InvitationId) -> Result<(), RuntimeError> {
        self.inner.with_state(|state| {
            let (domain, space) = {
                let host = state.host_mut()?;
                let status = host.claimer_invitation_status(invitation)?;
                (status.domain, status.space)
            };
            {
                state.invalidate_authoritative_peers();
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                host.dismiss_claimer_invitation(invitation, entropy)?;
            }
            let host = state.host_mut()?;
            let already_readable = host
                .list_spaces()
                .is_ok_and(|spaces| spaces.iter().any(|s| s.default_domain == domain));
            let still_pending = !already_readable
                && host.list_claimer_invitations()?.into_iter().any(|rec| {
                    rec.status.domain == domain
                        && matches!(
                            rec.status.phase,
                            ClaimerInvitationPhase::Imported
                                | ClaimerInvitationPhase::PendingManagementHost
                        )
                });
            if !still_pending {
                state.pending_space_roots.remove(&domain);
                state.pending_invitation_domains.remove(&domain);
                state.domain_sync_progress.remove(&domain);
                state.last_progress_emit.remove(&domain);
            }
            state.emit(ProductEvent::InvitationUpdated {
                invitation,
                domain,
                space,
            });
            Ok(())
        })?;
        self.inner.work_notify.notify_one();
        Ok(())
    }

    pub fn approve_recovery_target(
        &self,
        id: RecoveryTargetId,
        spec: RecoveryTargetSpec,
    ) -> Result<RecoveryTargetStatus, RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            Ok(host.approve_recovery_target(id, spec, entropy)?)
        })?;
        self.inner.notify_sync_work();
        Ok(out)
    }

    pub fn approve_local_custody(
        &self,
        destination: RecoveryTargetId,
        spec: LocalCustodySpec,
    ) -> Result<LocalCustodyStatus, RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            Ok(host.approve_local_custody(destination, spec, entropy)?)
        })?;
        self.inner.notify_sync_work();
        Ok(out)
    }

    pub fn protect_file_version(
        &self,
        target: ResourceRef,
        version: FileVersionId,
        backup: BackupId,
    ) -> Result<FileProtectionStatus, RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            Ok(host.protect_file_version(target, version, backup, entropy)?)
        })?;
        self.inner.notify_sync_work();
        Ok(out)
    }

    pub fn file_protection_status(
        &self,
        target: ResourceRef,
        version: FileVersionId,
    ) -> Result<FileProtectionStatus, RuntimeError> {
        self.inner.with_committed_state_now(|state| {
            let host = state.host_mut()?;
            Ok(host.file_protection_status(target, version)?)
        })
    }

    pub fn pending_custody_tasks(&self) -> Result<Vec<PendingCustodyTask>, RuntimeError> {
        self.inner.with_committed_state_now(|state| {
            let host = state.host_mut()?;
            Ok(host.pending_custody_tasks()?)
        })
    }

    pub async fn claim_invitation(
        &self,
        invitation: DomainInvitationV1,
        entrypoints: Vec<(EndpointId, Vec<SocketAddr>)>,
        hint_space_name: Option<String>,
    ) -> Result<ClaimerInvitationStatus, RuntimeError> {
        let converted = entrypoints
            .into_iter()
            .map(|(ep, addrs)| (ep, addrs.into_iter().map(TransportAddr::Ip).collect()))
            .collect();
        self.claim_invitation_transport(invitation, converted, hint_space_name)
            .await
    }

    pub async fn claim_invitation_transport(
        &self,
        invitation: DomainInvitationV1,
        entrypoints: Vec<(EndpointId, Vec<TransportAddr>)>,
        hint_space_name: Option<String>,
    ) -> Result<ClaimerInvitationStatus, RuntimeError> {
        let inviter_ep = invitation.issuer_endpoint;
        let admit = invitation
            .grant
            .admit_member()
            .ok_or(RuntimeError::Product(ProductError::Rule(
                RuleError::InvalidChange,
            )))?;
        let inv_id = invitation.grant.grant_id;
        let domain = admit.domain;
        let domain_genesis = admit.domain_genesis;
        let space = admit.space;
        let normalized_entrypoints = if entrypoints.is_empty() {
            vec![(inviter_ep, Vec::new())]
        } else {
            entrypoints
        };
        let raw_entrypoints: Vec<(EndpointId, Vec<String>)> = normalized_entrypoints
            .iter()
            .map(|(ep, addrs)| {
                let raw = addrs
                    .iter()
                    .filter_map(|addr| match addr {
                        TransportAddr::Ip(sock) => Some(sock.to_string()),
                        TransportAddr::Relay(relay) => Some(relay.to_string()),
                        #[allow(
                            unreachable_patterns,
                            reason = "iroh::TransportAddr is non_exhaustive across transport updates"
                        )]
                        _ => None,
                    })
                    .collect();
                (*ep, raw)
            })
            .collect();

        let status = self.inner.with_state(|state| {
            for (ep, addrs) in &normalized_entrypoints {
                for addr in addrs {
                    state.record_peer_addr_if_new(*ep, addr.clone());
                }
            }
            let identity_profile = state.identity_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                domain_anchors,
                pending_space_roots,
                pending_invitation_domains,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let status = host.import_invitation(
                &invitation,
                raw_entrypoints,
                hint_space_name,
                identity_profile,
                entropy,
            )?;
            if status.phase != ClaimerInvitationPhase::Rejected {
                domain_anchors.insert(domain, domain_genesis);
                if let Some(space_id) = space {
                    pending_space_roots.insert(domain, space_id.root_directory());
                }
                pending_invitation_domains.insert(domain);
            }
            events.append(ProductEvent::InvitationUpdated {
                invitation: inv_id,
                domain,
                space,
            });
            Ok::<_, RuntimeError>(status)
        })?;

        if status.phase != ClaimerInvitationPhase::Imported {
            if status.phase != ClaimerInvitationPhase::Rejected {
                self.inner.reconcile_gossip_topics();
                self.inner.work_notify.notify_one();
            }
            return Ok(status);
        }

        sync::try_claim_invitation_entrypoints(
            &self.inner,
            inv_id,
            domain,
            space,
            &normalized_entrypoints,
        )
        .await
    }

    pub async fn recover_identity_from_peer(
        &self,
        card: &identity_root::RecoveryCard,
        helper_endpoint: EndpointId,
        helper_addrs: Vec<TransportAddr>,
    ) -> Result<(LocalStoreId, Subject), RuntimeError> {
        let local_ep = self.endpoint_id();
        let user = card.binding().user;
        let max_frame = self.inner.with_state(|state| {
            if card.binding().profile != state.identity_profile {
                return Err(RuntimeError::Product(ProductError::InvalidInput));
            }
            let max_frame = state.max_frame_bytes;
            let host = state.host()?;
            if host.status().subject.is_some() || host.enrollee_pairing_status()?.is_some() {
                return Err(RuntimeError::Product(ProductError::AlreadyInitialized));
            }
            if host.host().session()?.user_setup_status()?.is_some() {
                return Err(RuntimeError::Product(ProductError::AlreadyInitialized));
            }
            Ok(max_frame)
        })?;

        let material = self.inner.with_state(|state| {
            let check =
                protocol_crypto::RecoveryMaterialCheck::new(card.binding(), &mut state.entropy)
                    .map_err(|_| RuntimeError::Product(ProductError::InvalidInput))?;
            card.phrase()
                .verify_recovery_material(&check)
                .map_err(|_| RuntimeError::Product(ProductError::InvalidInput))
        })?;

        let helper_key = iroh::PublicKey::from_bytes(helper_endpoint.as_bytes())
            .map_err(|_| RuntimeError::Product(ProductError::InvalidInput))?;
        let endpoint_addr = iroh::EndpointAddr {
            id: helper_key,
            addrs: helper_addrs.iter().cloned().collect(),
        };
        let mut shutdown_rx = self.inner.subscribe_shutdown();
        let (transport, watcher) = tokio::select! {
            biased;
            _ = wait_for_shutdown(&mut shutdown_rx) => return Err(RuntimeError::Shutdown),
            () = sleep(HANDSHAKE_TIMEOUT) => return Err(RuntimeError::Io(std::io::ErrorKind::TimedOut)),
            res = self.inner.endpoint.connect_recovery(endpoint_addr) => res?,
        };
        let watch_task = AbortOnDropHandle::new(spawn(watcher));

        let recovery_res = async {
            let protocol_profile = self
                .inner
                .state
                .lock()
                .map_err(|_| RuntimeError::LockPoisoned)?
                .protocol_profile;
            let prover_hs = self
                .inner
                .committed_transport(None, transport.send_recovery_hello(user))
                .await?;
            let challenge = self
                .inner
                .committed_transport(None, prover_hs.receive_challenge())
                .await?;
            let prover_proof = challenge.prove(protocol_profile, card.phrase())?;
            let mut prover_conn = self
                .inner
                .committed_transport(None, prover_proof.send_proof())
                .await?;

            let opening = prover_conn.begin_user_control(max_frame)?;
            let client = self.inner.committed_transport(None, opening.open()).await?;
            let mut fetch = self
                .inner
                .with_committed_session(|s| client.begin_reconcile(s, &material))
                .await?;

            loop {
                let progress = self
                    .inner
                    .with_durable_transition(|state| {
                        state.invalidate_authoritative_peers();
                        let RuntimeState { host, entropy, .. } = state;
                        let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                        let session = host.host_mut().session_mut()?;
                        Ok(fetch.advance(session, entropy)?)
                    })
                    .await??;
                match progress {
                    RecoveryControlFetchProgress::NeedsNetwork(_) => {
                        fetch = self
                            .inner
                            .committed_transport(None, fetch.exchange())
                            .await?;
                    }
                    RecoveryControlFetchProgress::Unavailable(_) => {
                        return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
                    }
                    RecoveryControlFetchProgress::Complete => break,
                    RecoveryControlFetchProgress::DiscoveredHeads(_)
                    | RecoveryControlFetchProgress::Staged(_)
                    | RecoveryControlFetchProgress::Retained(_) => {}
                }
            }
            self.inner
                .with_committed_session(|s| fetch.finish(s))
                .await?;

            let (store, subject, user_recovery) = self
                .inner
                .with_durable_transition(|state| {
                    state.invalidate_authoritative_peers();
                    let RuntimeState {
                        host,
                        entropy,
                        events,
                        sync_state,
                        ..
                    } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    let (subject, user_recovery) = host.complete_cold_recovery_with_record(
                        card.phrase(),
                        user,
                        None,
                        local_ep,
                        entropy,
                    )?;
                    let store = host.store_id();
                    let lock_state = host.lock_state();
                    sync_state.bump_epoch();
                    events.append(ProductEvent::HostChanged {
                        lock_state,
                        subject: Some(subject),
                    });
                    for addr in &helper_addrs {
                        state.record_peer_hint(helper_endpoint, addr.clone());
                    }
                    state.hydrate_pending_invitations();
                    state.collect_sync_peers(local_ep);
                    Ok((store, subject, user_recovery))
                })
                .await??;

            #[expect(
                clippy::let_underscore_must_use,
                reason = "local recovery is already durably committed; pushing recovery record back to prover is best-effort"
            )]
            let _ = self
                .inner
                .committed_transport(None, prover_conn.publish_user_recovery(&user_recovery))
                .await;
            prover_conn.close();
            drop(prover_conn);
            Ok::<_, RuntimeError>((store, subject))
        }
        .await;

        #[expect(
            clippy::let_underscore_must_use,
            reason = "transport watcher join completes cleanup after closing prover connection"
        )]
        let _ = watch_task.await;
        if recovery_res.is_ok() {
            self.inner.reconcile_gossip_topics();
            self.inner.notify_user_gossip();
            self.inner.work_notify.notify_one();
        }
        recovery_res
    }
}
