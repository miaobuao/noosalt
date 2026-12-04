use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use peer_fabric::{
    DeviceRef, FabricDataPlane, FabricEvent, FabricFacade, NodeIdentityStatus, SpaceId,
};

use super::mappers::{map_key_security_tier, map_sync_phase};
#[cfg(not(target_arch = "wasm32"))]
use super::tokio_rt;
use super::{
    NEXT_NODE_ID, NodeEntry, StagedSpaceRegistry, get_node, get_node_event_parts,
    get_node_fs_watches, get_node_service_bus, get_node_staged_spaces, get_node_streaming,
    has_recorded_subject, mark_recorded_subject, nodes_map, run_on_runtime,
};
use crate::runtime_services::accounts::{AccountBinding, record_bound_identity};
use crate::runtime_services::driver::{OpenNodeRequest, platform_driver};
use crate::runtime_services::error::ClientError;
use crate::runtime_services::fs_watch::FsWatchRegistry;
use crate::runtime_services::manifest::{UnitActivation, UnitKind};
use crate::runtime_services::model::*;
use crate::runtime_services::process::ProcessManager;
use crate::runtime_services::service_bus::ServiceBusState;
#[cfg(not(target_arch = "wasm32"))]
use crate::runtime_services::shell::ShellRuntimeState;
use crate::runtime_services::streaming::StreamingSessionRegistry;
use crate::runtime_services::sys_views::SysWatchTopic;

/// Best-effort startup sweep that forgets abandoned non-personal root Spaces
/// created by the local founder before `SetDomainRoot` committed (e.g. crash or
/// power loss during two-phase Space creation). The deterministic Personal Space
/// is never forgotten so userland can resume initialization safely on boot.
pub(super) async fn sweep_unmaterialized_spaces(
    fabric: &Arc<dyn FabricFacade>,
    staged_spaces: &StagedSpaceRegistry,
) {
    let Ok(local_user) = fabric.local_user().await else {
        return;
    };
    let personal_domain = SpaceId::personal(local_user).default_domain();
    let Ok(domains) = fabric.list_domains().await else {
        return;
    };
    for domain in domains {
        if domain == personal_domain || staged_spaces.contains_domain(domain) {
            continue;
        }
        if let Ok(Some(info)) = fabric.domain_info(domain).await
            && info.parent_domain.is_none()
            && info.domain_roots.is_empty()
            && info.owner == local_user
        {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort sweep of abandoned unmaterialized Space domains on boot"
            )]
            let _ = fabric.forget_domain_tree(domain).await;
        }
    }
}

pub async fn open_node(
    data_dir: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
) -> Result<u64, ClientError> {
    open_node_with_binding(
        data_dir,
        None,
        key_file,
        bind_addr,
        no_relay,
        NetworkPreferences::default(),
        None,
    )
    .await
}

pub(crate) async fn open_node_with_binding(
    data_dir: String,
    root_dir: Option<String>,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
    network: NetworkPreferences,
    account_binding: Option<AccountBinding>,
) -> Result<u64, ClientError> {
    run_on_runtime(async move {
        let driver = platform_driver()?;
        let data_dir_for_sys = data_dir.clone();
        let opened = driver
            .open_node(OpenNodeRequest {
                data_dir,
                root_dir,
                key_file,
                bind_addr,
                no_relay,
                network,
            })
            .await?;
        let sys = driver.shared_sys_tree()?;
        let fabric = opened.fabric;
        let staged_spaces = Arc::new(StagedSpaceRegistry::default());
        sweep_unmaterialized_spaces(&fabric, &staged_spaces).await;
        let id = NEXT_NODE_ID.fetch_add(1, Ordering::Relaxed);
        let mut guard = nodes_map()
            .lock()
            .map_err(|_| ClientError::internal("node registry poisoned"))?;
        guard.insert(
            id,
            NodeEntry {
                fs_apps: Arc::new(ProcessManager::with_runtime(
                    Arc::clone(&fabric),
                    sys,
                    Arc::clone(&staged_spaces),
                    account_binding.clone(),
                    data_dir_for_sys,
                )),
                service_bus: Arc::new(ServiceBusState::new()),
                streaming: Arc::new(StreamingSessionRegistry::new()),
                fs_watches: Arc::new(FsWatchRegistry::new()),
                #[cfg(not(target_arch = "wasm32"))]
                shell_state: Arc::new(ShellRuntimeState::new()),
                staged_spaces,
                account_binding,
                recorded_subject: Mutex::new(None),
                event_cursor: Arc::new(AtomicU64::new(0)),
                pairing_poll_gen: Arc::new(AtomicU64::new(0)),
                pairing_poll_cancel: Arc::new(tokio::sync::Notify::new()),
                close_tx: tokio::sync::watch::channel(false).0,
                fabric,
                shutdown: Mutex::new(Some(opened.shutdown)),
                reconcile_network: opened.reconcile_network,
            },
        );
        Ok(id)
    })
    .await
}

pub async fn close_node(node_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let entry = {
            let mut guard = nodes_map()
                .lock()
                .map_err(|_| ClientError::internal("node registry poisoned"))?;
            guard.remove(&node_id)
        };
        let Some(entry) = entry else {
            return Ok(());
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "having zero active event subscribers on close is normal"
        )]
        let _ = entry.close_tx.send(true);
        entry.pairing_poll_gen.fetch_add(1, Ordering::AcqRel);
        entry.pairing_poll_cancel.notify_waiters();
        entry.fs_apps.invalidate_all();
        entry.service_bus.clear();
        entry.fs_watches.clear();
        #[cfg(not(target_arch = "wasm32"))]
        entry.shell_state.try_clear();
        let local_user = entry.fabric.local_user().await.ok();
        for staged in entry.staged_spaces.drain_all() {
            let is_personal = local_user.is_some_and(|u| SpaceId::personal(u) == staged.space);
            if !is_personal {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup of uncommitted staged Space on node close"
                )]
                let _ = entry.fabric.forget_domain_tree(staged.domain).await;
            }
        }
        entry.streaming.abort_all(entry.fabric.as_ref()).await;
        let shutdown_fn = entry.shutdown.lock().ok().and_then(|mut s| s.take());
        if let Some(f) = shutdown_fn {
            f().await;
        }
        Ok(())
    })
    .await
}

pub async fn node_status(node_id: u64) -> Result<NodeStatus, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let status = fabric
            .status()
            .await
            .map_err(|e| ClientError::from_fabric("status", &e))?;
        let identity = match status.identity {
            NodeIdentityStatus::Uninitialized => NodeIdentityState::Uninitialized,
            NodeIdentityStatus::Locked => NodeIdentityState::Locked,
            NodeIdentityStatus::Unlocked { user, device } => {
                let subj = DeviceRef { user, device };
                if !has_recorded_subject(node_id, subj)? {
                    record_bound_identity(node_id, subj).await?;
                    mark_recorded_subject(node_id, subj)?;
                }
                NodeIdentityState::Unlocked {
                    user_hex: hex::encode(user.as_bytes()),
                    device_hex: hex::encode(device.as_bytes()),
                    personal_space_hex: hex::encode(SpaceId::personal(user).as_bytes()),
                }
            }
        };
        Ok(NodeStatus {
            node_id,
            store_hex: hex::encode(fabric.store_id()),
            identity,
            endpoint_hex: hex::encode(status.endpoint.as_bytes()),
            addrs: status.addrs,
            relay_urls: status.relay_urls,
            relay_connected: status.relay_connected,
            connected_peers: status.connected_peers,
            known_peers: status.known_peers,
            key_security_tier: map_key_security_tier(status.key_security_tier),
            has_sealed_root: status.has_sealed_root,
            recovery_backup_exported_at_ms: status.recovery_backup_exported_at_ms,
            can_assist_offline_sync: cfg!(all(
                not(target_arch = "wasm32"),
                not(target_os = "android"),
                not(target_os = "ios")
            )),
        })
    })
    .await
}

pub async fn list_domain_sync_progress(
    node_id: u64,
) -> Result<Vec<DomainSyncProgressInfo>, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let domains = fabric
            .list_domains()
            .await
            .map_err(|e| ClientError::from_fabric("list domains for progress", &e))?;
        let mut out = Vec::with_capacity(domains.len());
        for domain in domains {
            if let Ok(p) = fabric.sync_progress(domain).await {
                out.push(DomainSyncProgressInfo {
                    domain_hex: hex::encode(p.domain.as_bytes()),
                    phase: map_sync_phase(p.phase),
                    meta_done: p.meta.done(),
                    meta_total: p.meta.total(),
                    files_done: p.files.done(),
                    files_total: p.files.total(),
                    bytes_done: p.bytes.done(),
                    bytes_total: p.bytes.total(),
                });
            }
        }
        Ok(out)
    })
    .await
}

pub async fn unlock_node(node_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let (fabric, staged_spaces) = get_node_staged_spaces(node_id)?;
        fabric
            .unlock()
            .await
            .map_err(|e| ClientError::from_fabric("unlock node", &e))?;
        sweep_unmaterialized_spaces(&fabric, &staged_spaces).await;
        Ok(())
    })
    .await
}

pub async fn trigger_sync(node_id: u64) -> Result<(), ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        fabric
            .trigger_sync()
            .await
            .map_err(|e| ClientError::from_fabric("trigger sync", &e))
    })
    .await
}

pub async fn latest_cursor(node_id: u64) -> Result<u64, ClientError> {
    run_on_runtime(async move {
        let (_, _, _, _, cursor, _) = get_node_event_parts(node_id)?;
        Ok(cursor.load(Ordering::Relaxed))
    })
    .await
}

fn map_fabric_event_to_watch(cursor: u64, ev: &FabricEvent) -> Option<WatchEvent> {
    let (kind, domain_hex, space_hex, resource_hex, detail) = match ev {
        FabricEvent::HostChanged => (WatchEventKind::HostChanged, None, None, None, String::new()),
        FabricEvent::NetworkStateChanged => (
            WatchEventKind::NetworkChanged,
            None,
            None,
            None,
            String::new(),
        ),
        FabricEvent::LocalRetired => (
            WatchEventKind::LocalRetired,
            None,
            None,
            None,
            String::new(),
        ),
        FabricEvent::PairingUpdated => (
            WatchEventKind::PairingUpdated,
            None,
            None,
            None,
            String::new(),
        ),
        FabricEvent::InvitationUpdated => (
            WatchEventKind::InvitationUpdated,
            None,
            None,
            None,
            String::new(),
        ),
        FabricEvent::DomainControlUpdated { domain, head } => {
            let d_hex = hex::encode(domain.as_bytes());
            (
                WatchEventKind::SpaceChanged,
                Some(d_hex.clone()),
                Some(d_hex),
                None,
                hex::encode(head.as_bytes()),
            )
        }
        FabricEvent::RecordAccepted {
            domain,
            object,
            record_id,
        } => (
            WatchEventKind::ResourceUpdated,
            Some(hex::encode(domain.as_bytes())),
            None,
            Some(hex::encode(object.as_bytes())),
            hex::encode(record_id.as_bytes()),
        ),
        FabricEvent::OfflineDeliveryStateChanged {
            obligation_id,
            state,
        } => (
            WatchEventKind::OutboxUpdated,
            None,
            None,
            None,
            format!("{} {state:?}", hex::encode(obligation_id.as_bytes())),
        ),
        FabricEvent::DropUserPayloadReceived { parent_domain, .. } => {
            let d_hex = hex::encode(parent_domain.as_bytes());
            (
                WatchEventKind::DomainConverged,
                Some(d_hex.clone()),
                Some(d_hex),
                None,
                "drop".to_owned(),
            )
        }
        FabricEvent::EphemeralReceived(_) | FabricEvent::DropGapDetected { .. } => return None,
    };
    Some(WatchEvent {
        cursor,
        kind,
        domain_hex,
        space_hex,
        resource_hex,
        detail,
    })
}

pub(super) async fn refresh_cross_space_mounts_and_prune(
    node_id: u64,
    fabric: &Arc<dyn FabricFacade>,
    pm: &Arc<ProcessManager>,
) {
    let Ok(updated_pids) = pm.refresh_cross_space_mounts().await else {
        return;
    };
    if updated_pids.is_empty() {
        return;
    }
    let service_bus = get_node_service_bus(node_id).ok();
    let fs_watches = get_node_fs_watches(node_id).ok();
    let streaming = get_node_streaming(node_id).ok().map(|(_, _, s)| s);
    for pid in updated_pids {
        if let Some(ref sb) = service_bus {
            let dropped = sb.prune_for_pid(pid, pm);
            crate::runtime_services::service_bus::release_bus_resources(fabric.as_ref(), dropped)
                .await;
        }
        if let Some(ref watches) = fs_watches {
            watches.prune_for_pid(pid, pm);
        }
        if let Some(ref st) = streaming
            && let Ok(proc_ref) = pm.process(pid)
        {
            st.abort_stale_fs_writes_for_pid(
                fabric.as_ref(),
                pid,
                proc_ref.namespace.mount_revocation_epoch(),
            )
            .await;
        }
    }
}

fn drain_broadcast_batch<T: Clone>(
    rx: &mut tokio::sync::broadcast::Receiver<T>,
    first: T,
    max_items: usize,
) -> (Vec<T>, bool) {
    let mut batch = vec![first];
    let mut lagged = false;
    while batch.len() < max_items {
        match rx.try_recv() {
            Ok(ev) => batch.push(ev),
            Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {
                lagged = true;
                break;
            }
            Err(
                tokio::sync::broadcast::error::TryRecvError::Empty
                | tokio::sync::broadcast::error::TryRecvError::Closed,
            ) => break,
        }
    }
    (batch, lagged)
}

pub fn subscribe_events(
    node_id: u64,
    _cursor: u64,
    mut on_batch: impl FnMut(WatchBatch) -> bool + Send + 'static,
) -> Result<(), ClientError> {
    let (fabric, pm, service_bus, fs_watches, cursor_counter, mut close_rx) =
        get_node_event_parts(node_id)?;
    let data_plane: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;
    let task_fut = async move {
        if *close_rx.borrow() {
            return;
        }
        let mut fabric_rx = fabric.watch();
        let mut local_rx = service_bus.subscribe_local_events();
        let mut directive_rx = service_bus.subscribe_directives();
        let mut sys_topic_rx = pm.subscribe_sys_topics();
        loop {
            enum NextPoll {
                Closed,
                Fabric(Result<FabricEvent, tokio::sync::broadcast::error::RecvError>),
                Local(Result<ServiceEvent, tokio::sync::broadcast::error::RecvError>),
                Directive(Result<ServiceBusDirective, tokio::sync::broadcast::error::RecvError>),
                SysTopic(Result<SysWatchTopic, tokio::sync::broadcast::error::RecvError>),
            }

            let next = tokio::select! {
                biased;
                _ = close_rx.changed() => NextPoll::Closed,
                res = fabric_rx.recv() => NextPoll::Fabric(res),
                res = local_rx.recv() => NextPoll::Local(res),
                res = directive_rx.recv() => NextPoll::Directive(res),
                res = sys_topic_rx.recv() => NextPoll::SysTopic(res),
            };

            match next {
                NextPoll::Closed => break,
                NextPoll::SysTopic(Ok(first)) => {
                    let (topics, lagged) = drain_broadcast_batch(&mut sys_topic_rx, first, 64);
                    let unique_topics: Vec<SysWatchTopic> = topics
                        .into_iter()
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    let mut fs_watch_events =
                        fs_watches.match_synthetic_topics(&pm, &unique_topics);
                    if lagged {
                        fs_watch_events.extend(fs_watches.emit_lagged_for_all_valid(&pm));
                    }
                    if !lagged && fs_watch_events.is_empty() {
                        continue;
                    }
                    let batch = WatchBatch {
                        events: Vec::new(),
                        service_events: Vec::new(),
                        service_directives: Vec::new(),
                        fs_watch_events,
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged,
                        fault: None,
                    };
                    if !on_batch(batch) {
                        break;
                    }
                }
                NextPoll::SysTopic(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                    let fs_watch_events = fs_watches.emit_lagged_for_all_valid(&pm);
                    let batch = WatchBatch {
                        events: Vec::new(),
                        service_events: Vec::new(),
                        service_directives: Vec::new(),
                        fs_watch_events,
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged: true,
                        fault: None,
                    };
                    if !on_batch(batch) {
                        break;
                    }
                }
                NextPoll::SysTopic(Err(tokio::sync::broadcast::error::RecvError::Closed)) => {
                    break;
                }
                NextPoll::Directive(Ok(first)) => {
                    let (service_directives, lagged) =
                        drain_broadcast_batch(&mut directive_rx, first, 64);
                    let batch = WatchBatch {
                        events: Vec::new(),
                        service_events: Vec::new(),
                        service_directives,
                        fs_watch_events: Vec::new(),
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged,
                        fault: None,
                    };
                    if !on_batch(batch) {
                        break;
                    }
                }
                NextPoll::Directive(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                    let batch = WatchBatch {
                        events: Vec::new(),
                        service_events: Vec::new(),
                        service_directives: Vec::new(),
                        fs_watch_events: Vec::new(),
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged: true,
                        fault: None,
                    };
                    if !on_batch(batch) {
                        break;
                    }
                }
                NextPoll::Directive(Err(tokio::sync::broadcast::error::RecvError::Closed)) => {
                    break;
                }
                NextPoll::Local(Ok(first)) => {
                    let (service_events, lagged) = drain_broadcast_batch(&mut local_rx, first, 128);
                    let batch = WatchBatch {
                        events: Vec::new(),
                        service_events,
                        service_directives: Vec::new(),
                        fs_watch_events: Vec::new(),
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged,
                        fault: None,
                    };
                    if !on_batch(batch) {
                        break;
                    }
                }
                NextPoll::Local(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                    let batch = WatchBatch {
                        events: Vec::new(),
                        service_events: Vec::new(),
                        service_directives: Vec::new(),
                        fs_watch_events: Vec::new(),
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged: true,
                        fault: None,
                    };
                    if !on_batch(batch) {
                        break;
                    }
                }
                NextPoll::Local(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
                NextPoll::Fabric(Ok(first)) => {
                    let (raw_events, fabric_lagged) =
                        drain_broadcast_batch(&mut fabric_rx, first, 128);
                    let mut watch_events = Vec::new();
                    let mut service_events = Vec::new();
                    let mut fs_watch_seen: BTreeSet<(u64, String)> = BTreeSet::new();
                    let mut fs_watch_events = Vec::new();
                    let mut fs_trigger_domains = BTreeSet::new();
                    let mut sys_topics = BTreeSet::new();
                    for fev in &raw_events {
                        let cur = cursor_counter
                            .fetch_add(1, Ordering::Relaxed)
                            .wrapping_add(1);
                        if let Some(we) = map_fabric_event_to_watch(cur, fev) {
                            watch_events.push(we);
                        }
                        match fev {
                            FabricEvent::DomainControlUpdated { .. } => {
                                sys_topics.insert(SysWatchTopic::Spaces);
                                sys_topics.insert(SysWatchTopic::Storage);
                            }
                            FabricEvent::InvitationUpdated => {
                                sys_topics.insert(SysWatchTopic::Spaces);
                            }
                            FabricEvent::NetworkStateChanged => {
                                sys_topics.insert(SysWatchTopic::Node);
                                sys_topics.insert(SysWatchTopic::Spaces);
                            }
                            FabricEvent::HostChanged | FabricEvent::LocalRetired => {
                                sys_topics.insert(SysWatchTopic::Node);
                                sys_topics.insert(SysWatchTopic::Devices);
                                sys_topics.insert(SysWatchTopic::Spaces);
                            }
                            FabricEvent::PairingUpdated => {
                                sys_topics.insert(SysWatchTopic::Devices);
                            }
                            FabricEvent::RecordAccepted { .. } => {
                                sys_topics.insert(SysWatchTopic::Storage);
                            }
                            _ => {}
                        }
                        // Refresh mounts & prune revoked watches/pubsub/streams IMMEDIATELY
                        // mid-batch on DomainControlUpdated / InvitationUpdated / LocalRetired
                        // so subsequent events in the same batch can NEVER leak past a revocation!
                        if matches!(
                            fev,
                            FabricEvent::DomainControlUpdated { .. }
                                | FabricEvent::InvitationUpdated
                                | FabricEvent::LocalRetired
                        ) {
                            refresh_cross_space_mounts_and_prune(node_id, &fabric, &pm).await;
                        }
                        let dead_resources = service_bus.reap_dead_pids(&pm);
                        crate::runtime_services::service_bus::release_bus_resources(
                            fabric.as_ref(),
                            dead_resources,
                        )
                        .await;
                        if let FabricEvent::RecordAccepted { domain, .. }
                        | FabricEvent::DomainControlUpdated { domain, .. } = fev
                        {
                            fs_trigger_domains.insert(*domain);
                        }
                        service_events.extend(service_bus.dispatch_fabric_event(fev, &pm));
                        for vwe in fs_watches.match_fabric_event(&data_plane, &pm, fev).await {
                            if fs_watch_seen.insert((vwe.pid, vwe.watch_id.clone())) {
                                fs_watch_events.push(vwe);
                            }
                        }
                    }
                    if !sys_topics.is_empty() {
                        let topic_vec: Vec<SysWatchTopic> = sys_topics.into_iter().collect();
                        for vwe in fs_watches.match_synthetic_topics(&pm, &topic_vec) {
                            if fs_watch_seen.insert((vwe.pid, vwe.watch_id.clone())) {
                                fs_watch_events.push(vwe);
                            }
                        }
                    }
                    for domain in fs_trigger_domains {
                        if let Ok(Some(info)) = fabric.domain_info(domain).await
                            && info.parent_domain.is_none()
                        {
                            let space = SpaceId::from_domain(domain);
                            if let Ok(matches) = pm.resolve_matching_fs_triggers(space, None).await
                            {
                                for m in matches {
                                    if matches!(m.unit_kind, UnitKind::Service | UnitKind::Oneshot)
                                        && m.activation == UnitActivation::OnDemand
                                    {
                                        #[expect(
                                            clippy::let_underscore_must_use,
                                            reason = "background FS trigger activation is best-effort"
                                        )]
                                        let _ = pm
                                            .ensure_service_unit_running(
                                                m.source_space_hex.as_deref(),
                                                &m.app_id,
                                                &m.unit_id,
                                            )
                                            .await;
                                    }
                                }
                            }
                        }
                    }
                    if fabric_lagged {
                        refresh_cross_space_mounts_and_prune(node_id, &fabric, &pm).await;
                        fs_watch_events.extend(fs_watches.emit_lagged_for_all_valid(&pm));
                    }
                    if !fabric_lagged
                        && watch_events.is_empty()
                        && service_events.is_empty()
                        && fs_watch_events.is_empty()
                    {
                        continue;
                    }
                    let batch = WatchBatch {
                        events: watch_events,
                        service_events,
                        service_directives: Vec::new(),
                        fs_watch_events,
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged: fabric_lagged,
                        fault: None,
                    };
                    if !on_batch(batch) {
                        break;
                    }
                }
                NextPoll::Fabric(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                    refresh_cross_space_mounts_and_prune(node_id, &fabric, &pm).await;
                    let fs_watch_events = fs_watches.emit_lagged_for_all_valid(&pm);
                    let batch = WatchBatch {
                        events: Vec::new(),
                        service_events: Vec::new(),
                        service_directives: Vec::new(),
                        fs_watch_events,
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged: true,
                        fault: None,
                    };
                    if !on_batch(batch) {
                        break;
                    }
                }
                NextPoll::Fabric(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
            }
        }
    };
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio_rt()?.spawn(task_fut);
    }
    #[cfg(target_arch = "wasm32")]
    {
        n0_future::task::spawn(task_fut);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::drain_broadcast_batch;

    #[test]
    fn drain_broadcast_batch_reports_mid_batch_lag_without_swallowing() {
        let (tx, mut rx) = tokio::sync::broadcast::channel::<u32>(2);
        tx.send(1).expect("send 1");
        let first = rx.try_recv().expect("recv 1");
        // Overflow ring buffer of capacity 2 while receiver is mid-drain.
        tx.send(2).expect("send 2");
        tx.send(3).expect("send 3");
        tx.send(4).expect("send 4");

        let (batch, lagged) = drain_broadcast_batch(&mut rx, first, 128);
        assert_eq!(batch, vec![1]);
        assert!(
            lagged,
            "mid-batch TryRecvError::Lagged must be surfaced rather than swallowed"
        );
    }
}
