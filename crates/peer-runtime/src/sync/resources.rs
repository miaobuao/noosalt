use peer_transport::{DeviceConnection, ResourceSealFetchProgress, TransportError};
use protocol_types::replication::ReplicaMetadataScope;
use protocol_types::{AccessDomainId, ResourceRef};
use replica_kernel::RuleError;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};

use crate::actor::{RuntimeError, RuntimeInner, RuntimeState, flush_web_namespace};
use crate::cursor::ProductEvent;

pub(super) fn is_control_stale_err(err: &RuntimeError) -> bool {
    matches!(
        err,
        RuntimeError::Rule(
            RuleError::NotAuthorized
                | RuleError::MissingControl(_)
                | RuleError::WaitingSeal
                | RuleError::WaitingKeys
        ) | RuntimeError::Intent(peer_workflows::IntentError::Rule(
            RuleError::NotAuthorized
                | RuleError::MissingControl(_)
                | RuleError::WaitingSeal
                | RuleError::WaitingKeys
        )) | RuntimeError::Product(
            peer_workflows::ProductError::Rule(
                RuleError::NotAuthorized
                    | RuleError::MissingControl(_)
                    | RuleError::WaitingSeal
                    | RuleError::WaitingKeys
            ) | peer_workflows::ProductError::Intent(peer_workflows::IntentError::Rule(
                RuleError::NotAuthorized
                    | RuleError::MissingControl(_)
                    | RuleError::WaitingSeal
                    | RuleError::WaitingKeys
            ))
        ) | RuntimeError::Transport(TransportError::Rule(
            RuleError::NotAuthorized
                | RuleError::MissingControl(_)
                | RuleError::WaitingSeal
                | RuleError::WaitingKeys
        ))
    )
}

pub(super) async fn maybe_handle_directory_meta_event<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    domain: AccessDomainId,
    target: ResourceRef,
    retained_meta: bool,
) -> Result<bool, RuntimeError> {
    let space_found = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let host = state.host_mut()?;
        let mut found = None;
        host.with_session_and_objects(|session, _, caller| {
            let proofs = session.cached_resource_seal_proofs(target)?;
            let kernel = session.kernel()?;
            if kernel.space_root(caller, domain).ok().flatten() == Some(target) {
                let handle = kernel.open_read(caller, target.domain, target.resource, &proofs)?;
                if let Some(hdr) = kernel.directory_view(&handle)?.space() {
                    found = Some(hdr.space());
                }
            }
            Ok(())
        })?;
        Ok(found)
    })?;

    if space_found.is_some() || retained_meta {
        flush_web_namespace(inner).await?;
    }

    let mut emitted_space = false;
    inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(());
        }
        if retained_meta {
            state.emit(ProductEvent::ResourceUpdated {
                target,
                version: None,
            });
        }
        if let Some(space) = space_found {
            state.pending_space_roots.remove(&domain);
            state.pending_invitation_domains.remove(&domain);
            if retained_meta {
                state.emit(ProductEvent::SpaceChanged { space, domain });
                emitted_space = true;
            }
        }
        Ok(())
    })?;
    if emitted_space {
        inner.reconcile_gossip_topics();
    }
    Ok(space_found.is_some())
}

pub(super) fn needs_resource_seal_proofs<R: InstallationRepository, O: ObjectRepository>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    target: ResourceRef,
) -> Result<bool, RuntimeError> {
    inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(false);
        }
        let session = state.session()?;
        let kernel = session.kernel()?;
        let authority = kernel.authority(target.domain)?;
        let head = authority.qualified_control()?;
        let plan = authority.seal_boundary_plan(head)?;
        if plan.controls().is_empty() {
            return Ok(false);
        }
        Ok(session.cached_resource_seal_proofs(target)?.is_empty())
    })
}

pub(super) async fn ensure_resource_seal_proofs<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    epoch: u64,
    conn: &DeviceConnection,
    target: ResourceRef,
    max_frame: usize,
) -> Result<(), RuntimeError> {
    let Some(mut fetch) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let kernel = state.session()?.kernel()?;
        let through = kernel.authority(target.domain)?.qualified_control()?;
        Ok(Some(conn.begin_resource_seal_fetch(
            kernel, target, through, max_frame,
        )?))
    })?
    else {
        return Ok(());
    };
    loop {
        let Some(progress) = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let session = state.session()?;
            Ok(Some(fetch.advance(session)?))
        })?
        else {
            return Ok(());
        };
        match progress {
            ResourceSealFetchProgress::NeedsNetwork(_) => {
                fetch = inner.epoch_transport(epoch, fetch.exchange()).await?;
            }
            ResourceSealFetchProgress::Authenticated(_) => {}
            ResourceSealFetchProgress::Complete => break,
        }
    }
    let Some(proofs) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        Ok(Some(fetch.finish(state.session()?)?))
    })?
    else {
        return Ok(());
    };

    let Some(missing) = inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(None);
        }
        let kernel = state.session()?.kernel()?;
        Ok(Some(kernel.missing_resource_seal_chain_facts(
            target.domain,
            target.resource,
            &proofs,
        )?))
    })?
    else {
        return Ok(());
    };
    if !missing.as_slice().is_empty() {
        let Some(opening) = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            let kernel = state.session()?.kernel()?;
            Ok(Some(conn.begin_metadata(
                kernel,
                ReplicaMetadataScope::Facts { target },
                max_frame,
            )?))
        })?
        else {
            return Ok(());
        };
        let client = inner.epoch_transport(epoch, opening.open()).await?;
        let Some(mut facts_fetch) = inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(None);
            }
            Ok(Some(client.begin_fetch(state.session()?, &missing)?))
        })?
        else {
            return Ok(());
        };
        loop {
            let Some(progress) = inner.with_state(|state| {
                if !state.sync_state.is_current_epoch(epoch) {
                    return Ok(None);
                }
                state.invalidate_authoritative_peers();
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let mut out = None;
                host.with_session_and_objects(|session, _, _| {
                    out = Some(facts_fetch.advance(session, entropy));
                    Ok(())
                })?;
                Ok(Some(out.unwrap()?))
            })?
            else {
                return Ok(());
            };
            match progress {
                peer_transport::MetadataFetchProgress::NeedsNetwork(_) => {
                    facts_fetch = inner.epoch_transport(epoch, facts_fetch.exchange()).await?;
                }
                peer_transport::MetadataFetchProgress::Unavailable(_) => {
                    return Err(RuntimeError::Transport(TransportError::UnexpectedEnd));
                }
                peer_transport::MetadataFetchProgress::Complete => break,
                peer_transport::MetadataFetchProgress::Compared
                | peer_transport::MetadataFetchProgress::WaitingDependencies(_)
                | peer_transport::MetadataFetchProgress::Retained(_) => {}
            }
        }
        inner.with_state(|state| {
            if !state.sync_state.is_current_epoch(epoch) {
                return Ok(());
            }
            let session = state.session()?;
            Ok(facts_fetch.finish(session)?)
        })?;
    }

    inner.with_state(|state| {
        if !state.sync_state.is_current_epoch(epoch) {
            return Ok(());
        }
        state.invalidate_authoritative_peers();
        let RuntimeState { host, entropy, .. } = state;
        let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
        host.with_session_and_objects(|session, _, _| {
            Ok(session.cache_resource_seal_proofs(target.domain, &proofs, entropy)?)
        })?;
        Ok(())
    })?;
    Ok(())
}
