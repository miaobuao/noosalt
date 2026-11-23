use protocol_types::{AccessDomainId, FactId, ResourceId};

use super::types::{BoundedBodyCache, VerifiedBodyKey};
use super::web_storage::PrefetchProgressGuard;

#[test]
fn prefetch_progress_guard_stops_identical_zero_progress_livelock() {
    let mut guard = PrefetchProgressGuard::default();
    let a = [1_u8; 32];
    let b = [2_u8; 32];

    // First miss set always allowed.
    assert!(guard.check_and_record(vec![b, a], false));
    // Identical miss set (even in different order / with duplicates) with zero progress aborts.
    assert!(!guard.check_and_record(vec![a, b, a], false));
    // Making forward progress resets the stall detector cleanly.
    assert!(guard.check_and_record(vec![a, b], true));
    // New distinct miss set is allowed.
    assert!(guard.check_and_record(vec![b], false));
    // Repeating the new miss set without progress aborts.
    assert!(!guard.check_and_record(vec![b], false));
}

fn body_key(tag: u8) -> VerifiedBodyKey {
    (
        AccessDomainId::from_bytes([tag; 32]),
        ResourceId::from_bytes([tag; 32]),
        FactId::from_object_id(protocol_types::ObjectId::from_bytes([tag; 32])),
    )
}

#[test]
fn bounded_body_cache_evicts_oldest_fifo_and_ignores_duplicates() {
    let mut zero = BoundedBodyCache::with_capacity(0);
    assert!(!zero.insert(body_key(1)));
    assert!(zero.is_empty());

    let mut cache = BoundedBodyCache::with_capacity(3);
    assert!(cache.is_empty());
    let (k1, k2, k3, k4, k5) = (
        body_key(1),
        body_key(2),
        body_key(3),
        body_key(4),
        body_key(5),
    );
    assert!(cache.insert(k1));
    assert!(cache.insert(k2));
    assert!(cache.insert(k3));
    assert_eq!(cache.len(), 3);
    assert!(cache.contains(&k1));
    assert!(cache.contains(&k2));
    assert!(cache.contains(&k3));

    // Duplicate insert must be a no-op and preserve k1 as oldest FIFO entry.
    assert!(!cache.insert(k1));
    assert_eq!(cache.len(), 3);

    // Inserting k4 evicts k1.
    assert!(cache.insert(k4));
    assert_eq!(cache.len(), 3);
    assert!(!cache.contains(&k1));
    assert!(cache.contains(&k2));
    assert!(cache.contains(&k3));
    assert!(cache.contains(&k4));

    // Inserting k5 evicts k2.
    assert!(cache.insert(k5));
    assert_eq!(cache.len(), 3);
    assert!(!cache.contains(&k2));
    assert!(cache.contains(&k3));
    assert!(cache.contains(&k4));
    assert!(cache.contains(&k5));
}

#[cfg(not(target_arch = "wasm32"))]
mod native_tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use iroh::RelayMode;
    use iroh::address_lookup::memory::MemoryLookup;
    use iroh::endpoint::presets;
    use local_repository::{FileObjectRepository, SqliteInstallationRepository, SqliteRepository};
    use n0_future::time::Instant;
    use peer_transport::TransportEndpoint;
    use peer_workflows::{Host, KeyHostInteraction, RecoveryMaterialHost, RecoverySetupRequest};
    use platform_keyhost::{FileRecoveryMaterialHost, FileStoreKeyHost};
    use protocol_crypto::EntropySource;
    use protocol_types::{
        EndpointId, EntryName, IdentityProfileId, OperationId, ProtocolProfileId, SpaceId,
    };
    use replica_kernel::authority::Role;
    use replica_kernel::{GrantAudience, Subject};

    use super::super::RuntimeHandle;
    use super::super::realtime::dial_realtime_connection;
    use super::super::state::RuntimeState;
    use super::super::types::{
        BoundedBodyCache, DEFAULT_MAX_FRAME_BYTES, DEFAULT_POLL_INTERVAL,
        MAX_ANTI_ENTROPY_QUEUE_BATCH, PooledPeerConnection, RuntimeConfig, SyncPolicy,
    };
    use crate::cursor::{EventLog, SyncCoordinatorState};
    use crate::entropy::OsEntropy;
    use crate::sync;

    static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

    struct TempDirGuard(PathBuf);

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "noosalt-peer-runtime-unit-{}-{tag}-{seq}",
                std::process::id()
            ));
            if let Err(_err) = std::fs::remove_dir_all(&path) {}
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            if let Err(_err) = std::fs::remove_dir_all(&self.0) {}
        }
    }

    fn endpoint_from_u32(idx: u32) -> EndpointId {
        let mut raw = [0_u8; 32];
        raw[..4].copy_from_slice(&idx.to_be_bytes());
        EndpointId::from_bytes(raw)
    }

    fn blank_state(
        host: Option<Host<SqliteInstallationRepository, FileObjectRepository>>,
    ) -> RuntimeState<SqliteInstallationRepository, FileObjectRepository> {
        RuntimeState {
            host,
            entropy: OsEntropy::open().unwrap(),
            events: EventLog::with_capacity(16),
            sync_state: SyncCoordinatorState::new(),
            sync_policy: SyncPolicy::default(),
            body_sync_policy: crate::BodySyncPolicy::default(),
            domain_areas: BTreeMap::new(),
            domain_sync_index_cache: BTreeMap::new(),
            gc_policy: crate::GcPolicy::default(),
            peer_addrs: BTreeMap::new(),
            peer_backoff: BTreeMap::new(),
            peer_idle: BTreeMap::new(),
            peer_hints: BTreeMap::new(),
            pending_space_roots: BTreeMap::new(),
            pending_invitation_domains: BTreeSet::new(),
            domain_sync_progress: BTreeMap::new(),
            last_progress_emit: BTreeMap::new(),
            sync_wake_seq: 0,
            memory_lookup: MemoryLookup::new(),
            verified_complete_bodies: BoundedBodyCache::new(),
            cached_authoritative_peers: None,
            anti_entropy_cursor: None,
            domain_anchors: BTreeMap::new(),
            identity_profile: IdentityProfileId::from_bytes([0xaa; 32]),
            protocol_profile: ProtocolProfileId::from_bytes([0xbb; 32]),
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            poll_interval: DEFAULT_POLL_INTERVAL,
            storage_namespace: None,
            storage_fault: None,
            shutdown: false,
        }
    }

    fn create_test_host(
        dir: &TempDirGuard,
        local_ep: EndpointId,
    ) -> (
        Host<SqliteInstallationRepository, FileObjectRepository>,
        Subject,
    ) {
        let mut entropy = OsEntropy::open().unwrap();
        let mut key_host = FileStoreKeyHost::approve_target(dir.0.join("store.key")).unwrap();
        let mut rec_host =
            FileRecoveryMaterialHost::approve_target(dir.0.join("recovery.card")).unwrap();
        let repo = SqliteRepository::discover(dir.0.join("store.sqlite"))
            .unwrap()
            .into_repository();
        let mut op_bytes = [0_u8; 32];
        entropy.fill_256_bits(&mut op_bytes).unwrap();
        let setup = RecoverySetupRequest {
            target: rec_host.target(),
            operation: OperationId::from_bytes(op_bytes),
            profile: IdentityProfileId::from_bytes([0xaa; 32]),
        };
        let obj_path = dir.0.join("objects");
        let host = Host::create_installation(
            repo,
            |store| FileObjectRepository::create(&obj_path, store),
            &mut key_host,
            &mut rec_host,
            setup,
            local_ep,
            KeyHostInteraction::UserInitiated,
            &mut entropy,
        )
        .unwrap();
        let subject = host.status().subject.unwrap();
        (host, subject)
    }

    #[test]
    fn authoritative_peer_endpoints_caches_and_invalidates_on_host_mut() {
        let dir = TempDirGuard::new("auth-peer-cache");
        let local_ep = endpoint_from_u32(1);
        let (host, _) = create_test_host(&dir, local_ep);
        let mut state = blank_state(Some(host));

        assert!(state.cached_authoritative_peers.is_none());
        let first = state.authoritative_peer_endpoints();
        assert!(state.cached_authoritative_peers.is_some());
        let second = state.authoritative_peer_endpoints();
        assert!(
            Arc::ptr_eq(&first, &second),
            "subsequent call without host mutation must hit cache"
        );

        // Mutating host via host_mut() must invalidate the cached Arc.
        let _ = state.host_mut().unwrap();
        assert!(state.cached_authoritative_peers.is_none());

        let third = state.authoritative_peer_endpoints();
        assert!(
            !Arc::ptr_eq(&first, &third),
            "recomputation after host_mut must allocate a fresh peer set"
        );
        assert_eq!(*first, *third);
    }

    #[test]
    fn collect_sync_peers_with_backoff_fair_round_robin_and_hint_priority() {
        let mut state = blank_state(None);
        let local_ep = endpoint_from_u32(0);
        let total_remote = 150_u32;
        let mut peers = BTreeSet::new();
        peers.insert(local_ep);
        for i in 1..=total_remote {
            peers.insert(endpoint_from_u32(i));
        }
        state.cached_authoritative_peers = Some(Arc::new(peers));

        // Inject a gossip hint for peer 140 (well past the first batch of 64).
        let hinted_ep = endpoint_from_u32(140);
        state.peer_hints.entry(hinted_ep).or_default().user_sync = true;

        let mut seen_queued = BTreeSet::new();
        let future_idle = Instant::now() + Duration::from_secs(60);

        // Round 1: hinted peer 140 must be enqueued immediately alongside peers 1..=64.
        assert!(state.collect_sync_peers_with_backoff(local_ep, true));
        assert!(state.sync_state.pending().contains(&hinted_ep));
        assert!(!state.sync_state.pending().contains(&local_ep));
        assert_eq!(
            state.sync_state.pending().len(),
            1 + MAX_ANTI_ENTROPY_QUEUE_BATCH
        );
        assert_eq!(
            state.anti_entropy_cursor,
            Some(endpoint_from_u32(
                u32::try_from(MAX_ANTI_ENTROPY_QUEUE_BATCH).unwrap(),
            ))
        );
        while let Some((epoch, ep)) = state.sync_state.begin_next_sync() {
            assert_ne!(ep, local_ep);
            seen_queued.insert(ep);
            state.peer_hints.remove(&ep);
            assert_eq!(
                state.sync_state.complete_sync(epoch, ep),
                crate::cursor::SyncCompletion::Completed
            );
            state.peer_idle.insert(ep, (1, future_idle));
        }

        // Round 2: next 64 unhinted peers (65..=128).
        assert!(state.collect_sync_peers_with_backoff(local_ep, true));
        assert_eq!(
            state.sync_state.pending().len(),
            MAX_ANTI_ENTROPY_QUEUE_BATCH
        );
        assert_eq!(
            state.anti_entropy_cursor,
            Some(endpoint_from_u32(
                u32::try_from(MAX_ANTI_ENTROPY_QUEUE_BATCH * 2).unwrap(),
            ))
        );
        while let Some((epoch, ep)) = state.sync_state.begin_next_sync() {
            seen_queued.insert(ep);
            state.peer_hints.remove(&ep);
            assert_eq!(
                state.sync_state.complete_sync(epoch, ep),
                crate::cursor::SyncCompletion::Completed
            );
            state.peer_idle.insert(ep, (1, future_idle));
        }

        // Round 3: remaining peers (129..=150 minus already-idle 140 => 21 peers).
        assert!(state.collect_sync_peers_with_backoff(local_ep, true));
        assert_eq!(state.sync_state.pending().len(), 21);
        assert_eq!(
            state.anti_entropy_cursor,
            Some(endpoint_from_u32(total_remote))
        );
        while let Some((epoch, ep)) = state.sync_state.begin_next_sync() {
            seen_queued.insert(ep);
            state.peer_hints.remove(&ep);
            assert_eq!(
                state.sync_state.complete_sync(epoch, ep),
                crate::cursor::SyncCompletion::Completed
            );
            state.peer_idle.insert(ep, (1, future_idle));
        }

        // Every single remote peer was scheduled without starvation; local_ep never scheduled.
        assert_eq!(seen_queued.len(), total_remote as usize);
        assert!(!seen_queued.contains(&local_ep));
        for i in 1..=total_remote {
            assert!(seen_queued.contains(&endpoint_from_u32(i)));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn close_peer_connections_before_epoch_closes_only_older_epochs() {
        let bind = || async {
            let builder = iroh::Endpoint::builder(presets::Minimal)
                .relay_mode(RelayMode::Disabled)
                .clear_ip_transports()
                .bind_addr((Ipv4Addr::LOCALHOST, 0))
                .unwrap();
            let ep = TransportEndpoint::bind(builder).await.unwrap();
            let addrs: Vec<SocketAddr> = ep.addr().ip_addrs().copied().collect();
            (ep, addrs)
        };

        let dir_a = TempDirGuard::new("epoch-close-a");
        let dir_b = TempDirGuard::new("epoch-close-b");
        let (ep_a, addrs_a) = bind().await;
        let (ep_b, addrs_b) = bind().await;
        let (host_a, _subj_a) = create_test_host(&dir_a, ep_a.id());
        let (host_b, subj_b) = create_test_host(&dir_b, ep_b.id());

        let mut cfg = RuntimeConfig::new(
            IdentityProfileId::from_bytes([0xaa; 32]),
            ProtocolProfileId::from_bytes([0xbb; 32]),
        );
        cfg.poll_interval = Duration::from_secs(60);
        let handle_a = RuntimeHandle::spawn(host_a, ep_a, cfg.clone()).unwrap();
        let handle_b = RuntimeHandle::spawn(host_b, ep_b, cfg).unwrap();

        // Introduce B to A via a space invitation so A recognizes B's device subject.
        let mut entropy = OsEntropy::open().unwrap();
        let mut op_raw = [0_u8; 32];
        entropy.fill_256_bits(&mut op_raw).unwrap();
        let mut space_raw = [0_u8; 32];
        entropy.fill_256_bits(&mut space_raw).unwrap();
        let space = handle_a
            .create_space(
                OperationId::from_bytes(op_raw),
                SpaceId::from_bytes(space_raw),
                EntryName::new("epoch-test").unwrap(),
            )
            .unwrap();
        let inv = handle_a
            .create_space_invitation(
                space.space,
                Role::Editor,
                true,
                GrantAudience::Targeted(subj_b.user),
                None,
            )
            .unwrap();
        let _ = handle_b
            .claim_invitation(inv, vec![(handle_a.endpoint_id(), addrs_a)], None)
            .await
            .unwrap();
        handle_a
            .register_peer_addr(handle_b.endpoint_id(), addrs_b)
            .unwrap();

        // Bump A's epoch to 2 so `epoch == 2` is current and cannot be
        // evicted by the background sync loop.
        let cur_epoch = handle_a.inner.state.lock().unwrap().sync_state.bump_epoch();
        assert_eq!(cur_epoch, 2);

        let ep_old = endpoint_from_u32(101);
        let ep_new = endpoint_from_u32(102);

        let (conn_old, watch_old) = sync::connect_device_session_for_test(
            &handle_a.inner,
            cur_epoch,
            handle_b.endpoint_id(),
            subj_b,
        )
        .await
        .unwrap();
        let (conn_new, watch_new) = sync::connect_device_session_for_test(
            &handle_a.inner,
            cur_epoch,
            handle_b.endpoint_id(),
            subj_b,
        )
        .await
        .unwrap();

        let rt_old = dial_realtime_connection(&handle_a.inner, 1, subj_b, handle_b.endpoint_id())
            .await
            .unwrap();
        let rt_new = dial_realtime_connection(&handle_a.inner, 2, subj_b, handle_b.endpoint_id())
            .await
            .unwrap();

        {
            let mut conns = handle_a.inner.peer_conns.lock().await;
            conns.clear();
            conns.insert(
                ep_old,
                PooledPeerConnection {
                    epoch: 1,
                    peer_subject: subj_b,
                    conn: conn_old,
                    watch_task: watch_old,
                },
            );
            conns.insert(
                ep_new,
                PooledPeerConnection {
                    epoch: 2,
                    peer_subject: subj_b,
                    conn: conn_new,
                    watch_task: watch_new,
                },
            );
        }
        {
            let mut rt = handle_a.inner.realtime_conns.lock().await;
            rt.clear();
            rt.insert(ep_old, rt_old);
            rt.insert(ep_new, rt_new);
        }

        // While peer_conns lock is contended, try_clear_peer_conns must report false.
        {
            let _hold = handle_a.inner.peer_conns.lock().await;
            assert!(!handle_a.inner.try_clear_peer_conns());
        }

        // Re-insert rt_old & rt_new because try_clear_peer_conns drained uncontended realtime_conns.
        let rt_old = dial_realtime_connection(&handle_a.inner, 1, subj_b, handle_b.endpoint_id())
            .await
            .unwrap();
        let rt_new = dial_realtime_connection(&handle_a.inner, 2, subj_b, handle_b.endpoint_id())
            .await
            .unwrap();
        {
            let mut rt = handle_a.inner.realtime_conns.lock().await;
            rt.insert(ep_old, rt_old);
            rt.insert(ep_new, rt_new);
        }

        // Closing connections before epoch 2 must remove epoch 1 and preserve epoch 2.
        handle_a.inner.close_peer_connections_before_epoch(2).await;

        {
            let conns = handle_a.inner.peer_conns.lock().await;
            assert!(!conns.contains_key(&ep_old));
            let kept = conns.get(&ep_new).expect("epoch 2 peer conn preserved");
            assert_eq!(kept.epoch, 2);
            assert!(!kept.conn.is_closed());
        }
        {
            let rt = handle_a.inner.realtime_conns.lock().await;
            assert!(!rt.contains_key(&ep_old));
            let kept = rt.get(&ep_new).expect("epoch 2 realtime conn preserved");
            assert_eq!(kept.epoch, 2);
            assert!(!kept.conn.is_closed());
        }

        assert!(handle_a.inner.try_clear_peer_conns());
        assert!(handle_a.inner.peer_conns.lock().await.is_empty());
        assert!(handle_a.inner.realtime_conns.lock().await.is_empty());

        handle_a.shutdown().await;
        handle_b.shutdown().await;
    }
}
