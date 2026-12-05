use std::collections::BTreeSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use peer_fabric::{DeviceRef, FabricEvent, FabricFacade, NodeIdentityStatus, SpaceId};

use super::blind::{
    hydrate_dedicated_blind_nodes_on_ready, sync_dedicated_blind_nodes_from_personal_space,
};
use super::mappers::{map_key_security_tier, map_sync_phase};
use super::push::{hydrate_push_preferences_on_ready, sync_push_preferences_from_personal_space};
#[cfg(not(target_arch = "wasm32"))]
use super::tokio_rt;
use super::{
    NEXT_NODE_ID, NodeEntry, StagedSpaceRegistry, get_node, get_node_event_parts, get_node_fs,
    get_node_fs_watches, get_node_push_runtime, get_node_service_bus, get_node_staged_spaces,
    get_node_streaming, has_recorded_subject, mark_recorded_subject, nodes_map, run_on_runtime,
};
use crate::runtime_services::accounts::{AccountBinding, record_bound_identity};
use crate::runtime_services::driver::{OpenNodeRequest, PushRuntimePort, platform_driver};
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
        let routing_override = (network.blind_dedicated_only, network.auto_blind_file_max_mb);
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
        let push_runtime = opened.push_runtime;
        if let Err(err) =
            hydrate_dedicated_blind_nodes_on_ready(&fabric, Some(routing_override)).await
        {
            (opened.shutdown)().await;
            return Err(err);
        }
        if let Err(err) = hydrate_push_preferences_on_ready(&fabric, push_runtime.as_ref()).await {
            (opened.shutdown)().await;
            return Err(err);
        }
        let staged_spaces = Arc::new(StagedSpaceRegistry::default());
        sweep_unmaterialized_spaces(&fabric, &staged_spaces).await;
        let id = NEXT_NODE_ID.fetch_add(1, Ordering::Relaxed);
        let pm = Arc::new(ProcessManager::with_runtime(
            Arc::clone(&fabric),
            sys,
            Arc::clone(&staged_spaces),
            account_binding.clone(),
            data_dir_for_sys,
        ));
        if fabric.local_user().await.is_ok() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort explicit boot seeding when unlocked on node open"
            )]
            let _ = pm.ensure_boot_seeded().await;
        }
        let service_bus = Arc::new(ServiceBusState::new());
        let streaming = Arc::new(StreamingSessionRegistry::new());
        let fs_watches = Arc::new(FsWatchRegistry::new());
        let event_cursor = Arc::new(AtomicU64::new(0));
        let (watch_batches_tx, _) = tokio::sync::broadcast::channel(256);
        let (close_tx, close_rx) = tokio::sync::watch::channel(false);

        {
            let mut guard = nodes_map()
                .lock()
                .map_err(|_| ClientError::internal("node registry poisoned"))?;
            guard.insert(
                id,
                NodeEntry {
                    fs_apps: Arc::clone(&pm),
                    service_bus: Arc::clone(&service_bus),
                    streaming: Arc::clone(&streaming),
                    fs_watches: Arc::clone(&fs_watches),
                    #[cfg(not(target_arch = "wasm32"))]
                    shell_state: Arc::new(ShellRuntimeState::new()),
                    staged_spaces,
                    account_binding,
                    recorded_subject: Mutex::new(None),
                    event_cursor: Arc::clone(&event_cursor),
                    watch_batches_tx: watch_batches_tx.clone(),
                    pairing_poll_gen: Arc::new(AtomicU64::new(0)),
                    pairing_poll_cancel: Arc::new(tokio::sync::Notify::new()),
                    close_tx,
                    fabric: Arc::clone(&fabric),
                    shutdown: Mutex::new(Some(opened.shutdown)),
                    reconcile_network: opened.reconcile_network,
                    push_runtime: push_runtime.as_ref().map(Arc::clone),
                },
            );
        }

        spawn_node_event_pump(
            fabric,
            push_runtime,
            pm,
            service_bus,
            fs_watches,
            streaming,
            event_cursor,
            watch_batches_tx,
            close_rx,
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
        entry.shell_state.clear().await;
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
            can_assist_offline_sync: platform_can_assist_offline_sync(),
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
        let push_runtime = get_node_push_runtime(node_id)?;
        fabric
            .unlock()
            .await
            .map_err(|e| ClientError::from_fabric("unlock node", &e))?;
        hydrate_dedicated_blind_nodes_on_ready(&fabric, None).await?;
        hydrate_push_preferences_on_ready(&fabric, push_runtime.as_ref()).await?;
        sweep_unmaterialized_spaces(&fabric, &staged_spaces).await;
        if let Ok((_, pm)) = get_node_fs(node_id) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort explicit boot seeding immediately after node unlock"
            )]
            let _ = pm.ensure_boot_seeded().await;
            pm.notify_sys_topic(SysWatchTopic::Node);
        }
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
        let (_, _, cursor, _, _) = get_node_event_parts(node_id)?;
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

async fn refresh_cross_space_mounts_and_prune_parts(
    fabric: &Arc<dyn FabricFacade>,
    pm: &Arc<ProcessManager>,
    service_bus: Option<&ServiceBusState>,
    fs_watches: Option<&FsWatchRegistry>,
    streaming: Option<&StreamingSessionRegistry>,
) {
    let Ok(updated_pids) = pm.refresh_cross_space_mounts().await else {
        return;
    };
    if updated_pids.is_empty() {
        return;
    }
    for pid in updated_pids {
        if let Some(sb) = service_bus {
            let dropped = sb.prune_for_pid(pid, pm);
            crate::runtime_services::service_bus::release_bus_resources(fabric.as_ref(), dropped)
                .await;
        }
        if let Some(watches) = fs_watches {
            watches.prune_for_pid(pid, pm);
        }
        if let Some(st) = streaming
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

pub(super) async fn refresh_cross_space_mounts_and_prune(
    node_id: u64,
    fabric: &Arc<dyn FabricFacade>,
    pm: &Arc<ProcessManager>,
) {
    let service_bus = get_node_service_bus(node_id).ok();
    let fs_watches = get_node_fs_watches(node_id).ok();
    let streaming = get_node_streaming(node_id).ok().map(|(_, _, s)| s);
    refresh_cross_space_mounts_and_prune_parts(
        fabric,
        pm,
        service_bus.as_deref(),
        fs_watches.as_deref(),
        streaming.as_deref(),
    )
    .await;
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

fn spawn_best_effort_push_resync(push_runtime: Option<&Arc<dyn PushRuntimePort>>) {
    let Some(rt) = push_runtime else {
        return;
    };
    let rt = Arc::clone(rt);
    let fut = async move {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "background push registration resync on domain or preference update is best-effort"
        )]
        let _ = rt.trigger_client_sync().await;
    };
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio::spawn(fut);
    }
    #[cfg(target_arch = "wasm32")]
    {
        n0_future::task::spawn(fut);
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "node-owned event pump receives all node subsystem Arcs explicitly to avoid registry lock lookups"
)]
fn spawn_node_event_pump(
    fabric: Arc<dyn FabricFacade>,
    push_runtime: Option<Arc<dyn PushRuntimePort>>,
    pm: Arc<ProcessManager>,
    service_bus: Arc<ServiceBusState>,
    fs_watches: Arc<FsWatchRegistry>,
    streaming: Arc<StreamingSessionRegistry>,
    cursor_counter: Arc<AtomicU64>,
    watch_batches_tx: tokio::sync::broadcast::Sender<WatchBatch>,
    mut close_rx: tokio::sync::watch::Receiver<bool>,
) {
    if *close_rx.borrow() {
        return;
    }
    // Subscribe synchronously before spawning so events emitted immediately after `open_node`
    // returns (e.g. initial cross-device sync or service directives) can never be missed.
    let mut fabric_rx = fabric.watch();
    let mut local_rx = service_bus.subscribe_local_events();
    let mut directive_rx = service_bus.subscribe_directives();
    let mut backend_watch_rx = fs_watches.subscribe_backend_events();

    let pump_fut = async move {
        let publish_batch = |batch: WatchBatch| {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "having zero active external watch subscribers is normal (e.g. CLI or background services)"
            )]
            let _ = watch_batches_tx.send(batch);
        };

        loop {
            enum NextPoll {
                Closed,
                Fabric(Result<FabricEvent, tokio::sync::broadcast::error::RecvError>),
                Local(Result<ServiceEvent, tokio::sync::broadcast::error::RecvError>),
                Directive(Result<ServiceBusDirective, tokio::sync::broadcast::error::RecvError>),
                BackendWatch(Result<FsWatchEvent, tokio::sync::broadcast::error::RecvError>),
            }

            let next = tokio::select! {
                biased;
                _ = close_rx.changed() => NextPoll::Closed,
                res = fabric_rx.recv() => NextPoll::Fabric(res),
                res = local_rx.recv() => NextPoll::Local(res),
                res = directive_rx.recv() => NextPoll::Directive(res),
                res = backend_watch_rx.recv() => NextPoll::BackendWatch(res),
            };

            match next {
                NextPoll::Closed => break,
                NextPoll::BackendWatch(Ok(first)) => {
                    let (raw_events, lagged) =
                        drain_broadcast_batch(&mut backend_watch_rx, first, 128);
                    let mut seen = BTreeSet::new();
                    let mut fs_watch_events = Vec::new();
                    for ev in raw_events {
                        if seen.insert((ev.pid, ev.watch_id.clone(), ev.path.clone())) {
                            fs_watch_events.push(ev);
                        }
                    }
                    if lagged {
                        fs_watch_events.extend(fs_watches.emit_lagged_for_all_valid(&pm));
                    }
                    if !lagged && fs_watch_events.is_empty() {
                        continue;
                    }
                    publish_batch(WatchBatch {
                        events: Vec::new(),
                        service_events: Vec::new(),
                        service_directives: Vec::new(),
                        fs_watch_events,
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged,
                        fault: None,
                    });
                }
                NextPoll::BackendWatch(Err(tokio::sync::broadcast::error::RecvError::Lagged(
                    _,
                ))) => {
                    let fs_watch_events = fs_watches.emit_lagged_for_all_valid(&pm);
                    publish_batch(WatchBatch {
                        events: Vec::new(),
                        service_events: Vec::new(),
                        service_directives: Vec::new(),
                        fs_watch_events,
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged: true,
                        fault: None,
                    });
                }
                NextPoll::BackendWatch(Err(tokio::sync::broadcast::error::RecvError::Closed)) => {
                    break;
                }
                NextPoll::Directive(Ok(first)) => {
                    let (service_directives, lagged) =
                        drain_broadcast_batch(&mut directive_rx, first, 64);
                    publish_batch(WatchBatch {
                        events: Vec::new(),
                        service_events: Vec::new(),
                        service_directives,
                        fs_watch_events: Vec::new(),
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged,
                        fault: None,
                    });
                }
                NextPoll::Directive(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                    publish_batch(WatchBatch {
                        events: Vec::new(),
                        service_events: Vec::new(),
                        service_directives: Vec::new(),
                        fs_watch_events: Vec::new(),
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged: true,
                        fault: None,
                    });
                }
                NextPoll::Directive(Err(tokio::sync::broadcast::error::RecvError::Closed)) => {
                    break;
                }
                NextPoll::Local(Ok(first)) => {
                    let (service_events, lagged) = drain_broadcast_batch(&mut local_rx, first, 128);
                    publish_batch(WatchBatch {
                        events: Vec::new(),
                        service_events,
                        service_directives: Vec::new(),
                        fs_watch_events: Vec::new(),
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged,
                        fault: None,
                    });
                }
                NextPoll::Local(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                    publish_batch(WatchBatch {
                        events: Vec::new(),
                        service_events: Vec::new(),
                        service_directives: Vec::new(),
                        fs_watch_events: Vec::new(),
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged: true,
                        fault: None,
                    });
                }
                NextPoll::Local(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
                NextPoll::Fabric(Ok(first)) => {
                    let (raw_events, fabric_lagged) =
                        drain_broadcast_batch(&mut fabric_rx, first, 128);
                    let mut watch_events = Vec::new();
                    let mut service_events = Vec::new();
                    let mut fs_watch_seen: BTreeSet<(u64, String, String)> = BTreeSet::new();
                    let mut fs_watch_events = Vec::new();
                    let mut fs_trigger_domains = BTreeSet::new();
                    let mut saw_domain_control_update = false;
                    for fev in &raw_events {
                        let cur = cursor_counter
                            .fetch_add(1, Ordering::Relaxed)
                            .wrapping_add(1);
                        if let Some(we) = map_fabric_event_to_watch(cur, fev) {
                            watch_events.push(we);
                        }
                        if matches!(fev, FabricEvent::DomainControlUpdated { .. }) {
                            saw_domain_control_update = true;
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
                            refresh_cross_space_mounts_and_prune_parts(
                                &fabric,
                                &pm,
                                Some(service_bus.as_ref()),
                                Some(fs_watches.as_ref()),
                                Some(streaming.as_ref()),
                            )
                            .await;
                        }
                        pm.dispatch_fabric_event(fev).await;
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
                    }
                    // Coalesce all backend-native watch events (Space/domain, /sys/*, /dev/mounts,
                    // /var) emitted synchronously while processing this fabric batch.
                    loop {
                        match backend_watch_rx.try_recv() {
                            Ok(vwe) => {
                                if fs_watch_seen.insert((
                                    vwe.pid,
                                    vwe.watch_id.clone(),
                                    vwe.path.clone(),
                                )) {
                                    fs_watch_events.push(vwe);
                                }
                            }
                            Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_)) => {
                                fs_watch_events.extend(fs_watches.emit_lagged_for_all_valid(&pm));
                                break;
                            }
                            Err(_) => break,
                        }
                    }
                    let mut need_push_resync = saw_domain_control_update;
                    if let Ok(local_user) = fabric.local_user().await
                        && fs_trigger_domains
                            .contains(&SpaceId::personal(local_user).default_domain())
                    {
                        if matches!(
                            sync_dedicated_blind_nodes_from_personal_space(&fabric).await,
                            Ok(true)
                        ) {
                            pm.notify_sys_topic(SysWatchTopic::Node);
                        }
                        if matches!(
                            sync_push_preferences_from_personal_space(
                                &fabric,
                                push_runtime.as_ref()
                            )
                            .await,
                            Ok(true)
                        ) {
                            pm.notify_sys_topic(SysWatchTopic::Node);
                            let cur = cursor_counter
                                .fetch_add(1, Ordering::Relaxed)
                                .wrapping_add(1);
                            watch_events.push(WatchEvent {
                                cursor: cur,
                                kind: WatchEventKind::HostChanged,
                                domain_hex: None,
                                space_hex: None,
                                resource_hex: None,
                                detail: "push_preferences".to_owned(),
                            });
                            need_push_resync = true;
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
                        refresh_cross_space_mounts_and_prune_parts(
                            &fabric,
                            &pm,
                            Some(service_bus.as_ref()),
                            Some(fs_watches.as_ref()),
                            Some(streaming.as_ref()),
                        )
                        .await;
                        if matches!(
                            sync_dedicated_blind_nodes_from_personal_space(&fabric).await,
                            Ok(true)
                        ) {
                            pm.notify_sys_topic(SysWatchTopic::Node);
                        }
                        if matches!(
                            sync_push_preferences_from_personal_space(
                                &fabric,
                                push_runtime.as_ref()
                            )
                            .await,
                            Ok(true)
                        ) {
                            pm.notify_sys_topic(SysWatchTopic::Node);
                            let cur = cursor_counter
                                .fetch_add(1, Ordering::Relaxed)
                                .wrapping_add(1);
                            watch_events.push(WatchEvent {
                                cursor: cur,
                                kind: WatchEventKind::HostChanged,
                                domain_hex: None,
                                space_hex: None,
                                resource_hex: None,
                                detail: "push_preferences".to_owned(),
                            });
                            need_push_resync = true;
                        }
                        pm.notify_space_watches_lagged();
                        fs_watch_events.extend(fs_watches.emit_lagged_for_all_valid(&pm));
                    }
                    if need_push_resync {
                        spawn_best_effort_push_resync(push_runtime.as_ref());
                    }
                    if !fabric_lagged
                        && watch_events.is_empty()
                        && service_events.is_empty()
                        && fs_watch_events.is_empty()
                    {
                        continue;
                    }
                    publish_batch(WatchBatch {
                        events: watch_events,
                        service_events,
                        service_directives: Vec::new(),
                        fs_watch_events,
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged: fabric_lagged,
                        fault: None,
                    });
                }
                NextPoll::Fabric(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
                    refresh_cross_space_mounts_and_prune_parts(
                        &fabric,
                        &pm,
                        Some(service_bus.as_ref()),
                        Some(fs_watches.as_ref()),
                        Some(streaming.as_ref()),
                    )
                    .await;
                    if matches!(
                        sync_dedicated_blind_nodes_from_personal_space(&fabric).await,
                        Ok(true)
                    ) {
                        pm.notify_sys_topic(SysWatchTopic::Node);
                    }
                    let mut watch_events = Vec::new();
                    if matches!(
                        sync_push_preferences_from_personal_space(&fabric, push_runtime.as_ref())
                            .await,
                        Ok(true)
                    ) {
                        pm.notify_sys_topic(SysWatchTopic::Node);
                        let cur = cursor_counter
                            .fetch_add(1, Ordering::Relaxed)
                            .wrapping_add(1);
                        watch_events.push(WatchEvent {
                            cursor: cur,
                            kind: WatchEventKind::HostChanged,
                            domain_hex: None,
                            space_hex: None,
                            resource_hex: None,
                            detail: "push_preferences".to_owned(),
                        });
                    }
                    spawn_best_effort_push_resync(push_runtime.as_ref());
                    pm.notify_space_watches_lagged();
                    let fs_watch_events = fs_watches.emit_lagged_for_all_valid(&pm);
                    publish_batch(WatchBatch {
                        events: watch_events,
                        service_events: Vec::new(),
                        service_directives: Vec::new(),
                        fs_watch_events,
                        next_cursor: cursor_counter.load(Ordering::Relaxed),
                        lagged: true,
                        fault: None,
                    });
                }
                NextPoll::Fabric(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
            }
        }
    };
    #[cfg(not(target_arch = "wasm32"))]
    {
        tokio::spawn(pump_fut);
    }
    #[cfg(target_arch = "wasm32")]
    {
        n0_future::task::spawn(pump_fut);
    }
}

pub fn subscribe_events(
    node_id: u64,
    _cursor: u64,
    mut on_batch: impl FnMut(WatchBatch) -> bool + Send + 'static,
) -> Result<(), ClientError> {
    let (pm, fs_watches, cursor_counter, mut watch_batches_rx, mut close_rx) =
        get_node_event_parts(node_id)?;
    let task_fut = async move {
        if *close_rx.borrow() {
            return;
        }
        loop {
            enum NextBatch {
                Closed,
                Batch(Result<WatchBatch, tokio::sync::broadcast::error::RecvError>),
            }
            let next = tokio::select! {
                biased;
                _ = close_rx.changed() => NextBatch::Closed,
                res = watch_batches_rx.recv() => NextBatch::Batch(res),
            };
            match next {
                NextBatch::Closed => break,
                NextBatch::Batch(Ok(batch)) => {
                    if !on_batch(batch) {
                        break;
                    }
                }
                NextBatch::Batch(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {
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
                NextBatch::Batch(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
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
