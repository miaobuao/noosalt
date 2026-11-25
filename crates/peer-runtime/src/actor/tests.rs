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
    use super::super::state::RuntimeState;
    use super::super::types::{
        BoundedBodyCache, DEFAULT_BACKOFF_BASE, DEFAULT_CONNECT_TIMEOUT,
        DEFAULT_INVITATION_ENTRYPOINT_TIMEOUT, DEFAULT_INVITATION_RETRY_BASE,
        DEFAULT_MAX_FRAME_BYTES, DEFAULT_POLL_INTERVAL, DEFAULT_REALTIME_IDLE_TIMEOUT,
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
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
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
            replicated_resources: BTreeMap::new(),
            identity_profile: IdentityProfileId::from_bytes([0xaa; 32]),
            protocol_profile: ProtocolProfileId::from_bytes([0xbb; 32]),
            max_frame_bytes: DEFAULT_MAX_FRAME_BYTES,
            poll_interval: DEFAULT_POLL_INTERVAL,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            invitation_entrypoint_timeout: DEFAULT_INVITATION_ENTRYPOINT_TIMEOUT,
            invitation_retry_base: DEFAULT_INVITATION_RETRY_BASE,
            backoff_base: DEFAULT_BACKOFF_BASE,
            realtime_idle_timeout: DEFAULT_REALTIME_IDLE_TIMEOUT,
            storage_namespace: None,
            local_storage_class: protocol_types::blind_mailbox::StorageClass::Ephemeral,
            peer_caps: BTreeMap::new(),
            blind_cursor_state: Default::default(),
            blind_cursor_hydrated: false,
            active_streaming_imports: BTreeMap::new(),
            aborted_streaming_imports: BTreeSet::new(),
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

        {
            let mut conns = handle_a.inner.lock_peer_conns();
            conns.clear();
            conns.insert(
                ep_old,
                PooledPeerConnection::new(1, subj_b, conn_old, watch_old),
            );
            conns.insert(
                ep_new,
                PooledPeerConnection::new(2, subj_b, conn_new, watch_new),
            );
        }

        // While peer_conns lock is contended, try_clear_peer_conns must report false.
        {
            let _hold = handle_a.inner.lock_peer_conns();
            assert!(!handle_a.inner.try_clear_peer_conns());
        }

        // Closing connections before epoch 2 must remove epoch 1 and preserve epoch 2.
        handle_a.inner.close_peer_connections_before_epoch(2).await;

        {
            let conns = handle_a.inner.lock_peer_conns();
            assert!(!conns.contains_key(&ep_old));
            let kept = conns.get(&ep_new).expect("epoch 2 peer conn preserved");
            assert_eq!(kept.epoch, 2);
            assert!(!kept.is_closed());
        }

        assert!(handle_a.inner.try_clear_peer_conns());
        assert!(handle_a.inner.lock_peer_conns().is_empty());

        handle_a.shutdown().await;
        handle_b.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn domain_sync_index_cache_invalidates_after_device_retirement_and_lock() {
        use protocol_types::replication::{
            DomainSyncFingerprint, DomainSyncKey, DomainSyncRangeClaim, DomainSyncRangeResolution,
            DomainSyncRequest, DomainSyncResponse,
        };
        use protocol_types::{AccessDomainId, FileImportId, ResourceId, ResourceRef};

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

        let mut entropy = OsEntropy::open().unwrap();
        let rand_32 = |ent: &mut OsEntropy| {
            let mut raw = [0_u8; 32];
            ent.fill_256_bits(&mut raw).unwrap();
            raw
        };

        let dir_a1 = TempDirGuard::new("sync-cache-a1");
        let dir_a2 = TempDirGuard::new("sync-cache-a2");
        let dir_b = TempDirGuard::new("sync-cache-b");
        let (ep_a1, addrs_a1) = bind().await;
        let (ep_a2, _addrs_a2) = bind().await;
        let (ep_b, addrs_b) = bind().await;

        let (host_a1, subj_a1) = create_test_host(&dir_a1, ep_a1.id());
        let (host_b, subj_b) = create_test_host(&dir_b, ep_b.id());

        let host_a2 = {
            let mut key_host =
                FileStoreKeyHost::approve_target(dir_a2.0.join("store.key")).unwrap();
            let repo = SqliteRepository::discover(dir_a2.0.join("store.sqlite"))
                .unwrap()
                .into_repository();
            let obj_path = dir_a2.0.join("objects");
            Host::create_blank_installation(
                repo,
                |store| FileObjectRepository::create(&obj_path, store),
                &mut key_host,
                KeyHostInteraction::UserInitiated,
                &mut entropy,
            )
            .unwrap()
        };

        let mut cfg = RuntimeConfig::new(
            IdentityProfileId::from_bytes([0xaa; 32]),
            ProtocolProfileId::from_bytes([0xbb; 32]),
        );
        cfg.poll_interval = Duration::from_millis(80);
        let alice1 = RuntimeHandle::spawn(host_a1, ep_a1, cfg.clone()).unwrap();
        let alice2 = RuntimeHandle::spawn(host_a2, ep_a2, cfg.clone()).unwrap();
        let bob = RuntimeHandle::spawn(host_b, ep_b, cfg).unwrap();

        // Pair Alice2 with Alice1 so both belong to Alice's identity.
        let offer = alice1.create_pairing_offer().unwrap();
        let ceremony = offer.ceremony;
        alice2.join_pairing(offer, addrs_a1.clone()).await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if alice1
                .list_approver_pairings()
                .unwrap()
                .iter()
                .any(|p| p.ceremony == ceremony && p.verified)
            {
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for pairing");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        alice1.approve_pairing(ceremony).unwrap();
        let subj_a2 = loop {
            if let Some(s) = alice2.status().unwrap().subject {
                break s;
            }
            assert!(
                Instant::now() < deadline,
                "timed out waiting for alice2 subject"
            );
            tokio::time::sleep(Duration::from_millis(25)).await;
        };

        // Bob creates the shared domain and admits Alice as Editor (so Alice1 is NOT the
        // domain manager and cannot auto-rotate the domain authority when retiring Alice2).
        let domain = AccessDomainId::from_bytes(rand_32(&mut entropy));
        bob.create_domain(OperationId::from_bytes(rand_32(&mut entropy)), domain)
            .unwrap();
        let inv = bob
            .create_domain_invitation(
                domain,
                Role::Editor,
                false,
                GrantAudience::Targeted(subj_a1.user),
                None,
            )
            .unwrap();
        alice1
            .claim_invitation(inv, vec![(bob.endpoint_id(), addrs_b.clone())], None)
            .await
            .unwrap();
        alice1
            .register_peer_addr(bob.endpoint_id(), addrs_b)
            .unwrap();
        bob.register_peer_addr(alice1.endpoint_id(), addrs_a1)
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let a1_ok = alice1
                .domain_summary(domain)
                .is_ok_and(|d| d.crypto_ready && d.members.contains_key(&subj_b.user));
            let a2_ok = alice2.domain_summary(domain).is_ok_and(|d| d.crypto_ready);
            let b_ok = bob
                .domain_summary(domain)
                .is_ok_and(|d| d.crypto_ready && d.members.contains_key(&subj_a1.user));
            if a1_ok && a2_ok && b_ok {
                break;
            }
            assert!(Instant::now() < deadline, "domain convergence timeout");
            tokio::time::sleep(Duration::from_millis(30)).await;
        }

        // Alice2 creates an unsealed file; wait until Alice1 retains it.
        let doc = ResourceRef {
            domain,
            resource: ResourceId::from_bytes(rand_32(&mut entropy)),
        };
        let v_a2 = alice2
            .create_file(
                FileImportId::from_bytes(rand_32(&mut entropy)),
                doc,
                b"written-by-alice2",
            )
            .unwrap();
        let a2_key = DomainSyncKey {
            resource: doc.resource,
            fact: v_a2.version.fact_id(),
        };
        alice2.sync_now().unwrap();
        alice1.sync_now().unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if alice1
                .list_file_tips(doc)
                .is_ok_and(|tips| tips.contains(&v_a2.version))
            {
                break;
            }
            assert!(Instant::now() < deadline, "alice1 did not retain a2 file");
            tokio::time::sleep(Duration::from_millis(30)).await;
        }

        let reconcile_keys_from_alice1 = || async {
            let is_stale_rt = |err: &super::super::types::RuntimeError| {
                matches!(
                    err,
                    super::super::types::RuntimeError::Rule(
                        replica_kernel::RuleError::StaleGeneration
                    ) | super::super::types::RuntimeError::Transport(
                        peer_transport::TransportError::Rule(
                            replica_kernel::RuleError::StaleGeneration
                        )
                    )
                )
            };
            let is_stale_tx = |err: &peer_transport::TransportError| {
                matches!(
                    err,
                    peer_transport::TransportError::Rule(
                        replica_kernel::RuleError::StaleGeneration
                    )
                )
            };
            for attempt in 0_u8..5 {
                let bob_epoch = bob.inner.state.lock().unwrap().sync_state.epoch();
                let (conn, _watch) = match sync::connect_device_session_for_test(
                    &bob.inner,
                    bob_epoch,
                    alice1.endpoint_id(),
                    subj_a1,
                )
                .await
                {
                    Ok(v) => v,
                    Err(err) if is_stale_rt(&err) && attempt < 4 => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                    Err(err) => panic!("connect_device_session_for_test failed: {err:?}"),
                };
                let opening = match bob
                    .inner
                    .with_committed_state(|state| {
                        let kernel = state.session()?.kernel()?;
                        Ok(conn.begin_domain_sync(kernel, domain, DEFAULT_MAX_FRAME_BYTES)?)
                    })
                    .await
                {
                    Ok(v) => v,
                    Err(err) if is_stale_rt(&err) && attempt < 4 => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                    Err(err) => panic!("begin_domain_sync failed: {err:?}"),
                };
                let client = match opening.open().await {
                    Ok(v) => v,
                    Err(err) if is_stale_tx(&err) && attempt < 4 => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                    Err(err) => panic!("opening.open failed: {err:?}"),
                };
                let req = DomainSyncRequest::Reconcile {
                    ranges: vec![DomainSyncRangeClaim {
                        start: None,
                        end: None,
                        count: 0,
                        fingerprint: DomainSyncFingerprint::ZERO,
                    }],
                };
                let fut = match bob
                    .inner
                    .with_committed_state(|state| {
                        let kernel = state.session()?.kernel()?;
                        Ok(client.exchange(kernel, &req))
                    })
                    .await
                {
                    Ok(v) => v,
                    Err(err) if is_stale_rt(&err) && attempt < 4 => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                    Err(err) => panic!("client.exchange prepare failed: {err:?}"),
                };
                let (client, resp) = match fut.await {
                    Ok(v) => v,
                    Err(err) if is_stale_tx(&err) && attempt < 4 => {
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                    Err(err) => panic!("reconcile exchange failed: {err:?}"),
                };
                let _ = client.finish();
                return match resp {
                    DomainSyncResponse::Reconcile { resolutions } => resolutions
                        .into_iter()
                        .flat_map(|r| match r {
                            DomainSyncRangeResolution::Items { items, .. } => items,
                            _ => Vec::new(),
                        })
                        .map(|item| item.key)
                        .collect::<Vec<_>>(),
                    other => panic!("unexpected reconcile response: {other:?}"),
                };
            }
            unreachable!("retry loop exited without returning")
        };

        // Warm Alice1's domain_sync_index_cache for (domain, Bob) BEFORE retiring Alice2.
        let before_keys = reconcile_keys_from_alice1().await;
        assert!(
            before_keys.contains(&a2_key),
            "before retiring Alice2, Reconcile must include Alice2's active fact"
        );
        let (auth_gen_before, fact_count_before) = alice1
            .inner
            .with_state(|state| {
                let k = state.session()?.kernel()?;
                Ok((k.authority(domain)?.generation(), k.retained_fact_count()))
            })
            .unwrap();
        assert!(
            alice1
                .inner
                .state
                .lock()
                .unwrap()
                .domain_sync_index_cache
                .contains_key(&(domain, subj_b.user)),
            "expected Alice1 domain_sync_index_cache to be warmed"
        );

        // Retire Alice2 on Alice1: bumps identities_epoch WITHOUT changing authority_generation
        // or retained_fact_count. Alice2's unsealed fact becomes ineligible immediately.
        alice1
            .retire_device(
                OperationId::from_bytes(rand_32(&mut entropy)),
                subj_a2.device,
            )
            .unwrap();
        let (auth_gen_after, fact_count_after) = alice1
            .inner
            .with_state(|state| {
                let k = state.session()?.kernel()?;
                Ok((k.authority(domain)?.generation(), k.retained_fact_count()))
            })
            .unwrap();
        assert_eq!(auth_gen_before, auth_gen_after);
        assert_eq!(fact_count_before, fact_count_after);
        assert!(
            alice1
                .list_file_tips_committed(doc)
                .await
                .is_ok_and(|t| t.is_empty()),
            "live kernel must immediately exclude retired Alice2's unsealed fact"
        );

        // Security invariant 1: Reconcile MUST NOT disclose retired Alice2's ineligible fact!
        let after_keys = reconcile_keys_from_alice1().await;
        bob.shutdown().await;
        alice2.shutdown().await;
        alice1.shutdown().await;
        assert!(
            !after_keys.contains(&a2_key),
            "stale domain_sync_index_cache leaked retired device's ineligible fact {a2_key:?} via Reconcile"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn lock_clears_domain_sync_index_cache() {
        use protocol_types::replication::DomainSyncIndex;
        use protocol_types::{AccessDomainId, UserId};

        let builder = iroh::Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .clear_ip_transports()
            .bind_addr((Ipv4Addr::LOCALHOST, 0))
            .unwrap();
        let ep = TransportEndpoint::bind(builder).await.unwrap();
        let dir = TempDirGuard::new("lock-clears-sync-cache");
        let (host, _) = create_test_host(&dir, ep.id());
        let cfg = RuntimeConfig::new(
            IdentityProfileId::from_bytes([0xaa; 32]),
            ProtocolProfileId::from_bytes([0xbb; 32]),
        );
        let handle = RuntimeHandle::spawn(host, ep, cfg).unwrap();

        let domain = AccessDomainId::from_bytes([0x44; 32]);
        let user = UserId::from_bytes([0x55; 32]);
        handle.inner.state.lock().unwrap().put_cached_sync_index(
            domain,
            user,
            super::super::types::DomainSyncIndexVersion {
                authority_generation: 1,
                identities_epoch: 1,
                retained_fact_count: 1,
                seal_cache_generation: 0,
            },
            Arc::new(DomainSyncIndex::new(domain, Vec::new())),
        );
        assert!(
            !handle
                .inner
                .state
                .lock()
                .unwrap()
                .domain_sync_index_cache
                .is_empty()
        );

        handle.lock().unwrap();
        let remaining = handle
            .inner
            .state
            .lock()
            .unwrap()
            .domain_sync_index_cache
            .len();
        handle.shutdown().await;
        assert_eq!(
            remaining, 0,
            "lock() left {remaining} cached DomainSyncIndex entries in memory"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rbsr_fetch_facts_aborts_on_non_progressing_has_more_response() {
        use std::sync::Mutex;
        use std::sync::atomic::AtomicUsize;

        use peer_transport::{ReplicaIncoming, TransportConnection, TransportProtocol};
        use protocol_types::replication::{
            DomainSyncItem, DomainSyncKey, DomainSyncRangeResolution, DomainSyncRequest,
            DomainSyncResponse,
        };
        use protocol_types::{FactId, ObjectId, ResourceKind};

        let mut entropy = OsEntropy::open().unwrap();
        let rand_32 = |ent: &mut OsEntropy| {
            let mut raw = [0_u8; 32];
            ent.fill_256_bits(&mut raw).unwrap();
            raw
        };

        let bob_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
        let bind_with_secret = |secret: Option<iroh::SecretKey>| async move {
            let mut builder = iroh::Endpoint::builder(presets::Minimal)
                .relay_mode(RelayMode::Disabled)
                .clear_ip_transports()
                .bind_addr((Ipv4Addr::LOCALHOST, 0))
                .unwrap();
            if let Some(s) = secret {
                builder = builder.secret_key(s);
            }
            let ep = TransportEndpoint::bind(builder).await.unwrap();
            let addrs: Vec<SocketAddr> = ep.addr().ip_addrs().copied().collect();
            (ep, addrs)
        };

        let dir_a = TempDirGuard::new("rbsr-loop-alice");
        let dir_b = TempDirGuard::new("rbsr-loop-bob");
        let (ep_a, addrs_a) = bind_with_secret(None).await;
        let (ep_b, addrs_b) = bind_with_secret(Some(bob_secret.clone())).await;

        let (host_a, subj_a) = create_test_host(&dir_a, ep_a.id());
        let (host_b, subj_b) = create_test_host(&dir_b, ep_b.id());

        let mut cfg = RuntimeConfig::new(
            IdentityProfileId::from_bytes([0xaa; 32]),
            ProtocolProfileId::from_bytes([0xbb; 32]),
        );
        cfg.poll_interval = Duration::from_secs(60);
        let alice = RuntimeHandle::spawn(host_a, ep_a, cfg.clone()).unwrap();
        let bob = RuntimeHandle::spawn(host_b, ep_b, cfg).unwrap();

        let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
        let space = alice
            .create_space(
                OperationId::from_bytes(rand_32(&mut entropy)),
                space_id,
                EntryName::new("RbsrLoop").unwrap(),
            )
            .unwrap();
        let domain = space.default_domain;
        let root_ref = space.space.root_ref();
        let inv = alice
            .create_space_invitation(
                space_id,
                Role::Editor,
                true,
                GrantAudience::Targeted(subj_b.user),
                None,
            )
            .unwrap();
        bob.claim_invitation(inv, vec![(alice.endpoint_id(), addrs_a)], None)
            .await
            .unwrap();
        alice
            .register_peer_addr(bob.endpoint_id(), addrs_b)
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            alice.sync_now().unwrap();
            bob.sync_now().unwrap();
            if bob.domain_summary(domain).is_ok_and(|d| d.crypto_ready)
                && bob.list_directory(root_ref).is_ok()
            {
                break;
            }
            assert!(Instant::now() < deadline, "initial convergence timeout");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        // Extract one valid, already-retained SignedFactEnvelopeV1 (the space root fact)
        // from Bob before shutting Bob's normal runtime down.
        let existing_root_fact = bob
            .with_host(|h, _| {
                let mut out = None;
                h.with_session_and_objects(|session, _, caller| {
                    let proofs = session.cached_resource_seal_proofs(root_ref)?;
                    let k = session.kernel()?;
                    let handle = k.open_read(caller, domain, root_ref.resource, &proofs)?;
                    let tips = k.directory_tips(&handle)?;
                    let fid = *tips.as_slice().first().unwrap();
                    out = Some(k.read_fact(&handle, fid)?.original().clone());
                    Ok(())
                })?;
                Ok(out.unwrap())
            })
            .unwrap();

        let bob_ep_id = bob.endpoint_id();
        bob.shutdown().await;

        // Reopen Bob's Host and bind a rogue responder using Bob's exact authenticated EndpointId.
        let bob_host = Mutex::new({
            let mut key_host = FileStoreKeyHost::approve_target(dir_b.0.join("store.key")).unwrap();
            let repo = SqliteRepository::discover(dir_b.0.join("store.sqlite"))
                .unwrap()
                .into_repository();
            let obj_path = dir_b.0.join("objects");
            let mut h = Host::open_existing(
                repo,
                |_| FileObjectRepository::open(&obj_path),
                &mut key_host,
                KeyHostInteraction::UserInitiated,
                &mut entropy,
            )
            .unwrap();
            h.unlock(
                subj_b,
                &mut key_host,
                KeyHostInteraction::UserInitiated,
                &mut entropy,
            )
            .unwrap();
            h
        });
        let (rogue_bob_ep, rogue_bob_addrs) = bind_with_secret(Some(bob_secret)).await;
        assert_eq!(rogue_bob_ep.id(), bob_ep_id);

        let fake_missing_key = DomainSyncKey {
            resource: root_ref.resource,
            fact: FactId::from_object_id(ObjectId::from_bytes([0xde; 32])),
        };
        let fetch_calls = Arc::new(AtomicUsize::new(0));
        let fetch_calls_srv = Arc::clone(&fetch_calls);
        let proto_profile = ProtocolProfileId::from_bytes([0xbb; 32]);

        let rogue_task = tokio::spawn(async move {
            let mut srv_entropy = OsEntropy::open().unwrap();
            let transport = loop {
                let Some(incoming) = rogue_bob_ep.accept_incoming().await else {
                    return;
                };
                let Ok(net) = incoming.finish_net().await else {
                    continue;
                };
                let Ok((transport, watcher)) = TransportConnection::from_net(net) else {
                    continue;
                };
                let _watch = tokio::spawn(watcher);
                if transport.protocol() == TransportProtocol::Replication {
                    break transport;
                }
            };
            let handshake = {
                let mut h = bob_host.lock().unwrap();
                let res = h
                    .host_mut()
                    .with_local_device(|session, caller, _| {
                        Ok(transport.begin_device_session(
                            session.kernel()?,
                            caller,
                            proto_profile,
                            subj_a,
                            &mut srv_entropy,
                        ))
                    })
                    .unwrap()
                    .unwrap();
                h.reauthenticate_caller().unwrap();
                res
            };
            let hello = handshake.exchange_hello().await.unwrap();
            let proving = {
                let mut h = bob_host.lock().unwrap();
                let res = h
                    .host_mut()
                    .with_local_device(|session, _, signer| {
                        Ok(hello.prove(session.kernel()?, signer))
                    })
                    .unwrap()
                    .unwrap();
                h.reauthenticate_caller().unwrap();
                res
            };
            let proof = proving.exchange_proof().await.unwrap();
            let conn = {
                let h = bob_host.lock().unwrap();
                proof
                    .finish(h.host().session().unwrap().kernel().unwrap())
                    .unwrap()
            };

            while let Ok(inc) = conn.accept_replica().await {
                match inc {
                    ReplicaIncoming::DomainControl(inc) => {
                        let mut server = {
                            let h = bob_host.lock().unwrap();
                            inc.qualify(h.host().session().unwrap()).unwrap()
                        };
                        while let Ok(Some(req)) = server.receive().await {
                            let mut reply = {
                                let h = bob_host.lock().unwrap();
                                req.prepare_reply(h.host().session().unwrap()).unwrap()
                            };
                            server = std::future::poll_fn(|cx| {
                                let h = bob_host.lock().unwrap();
                                reply.poll_send(h.host().session().unwrap(), cx)
                            })
                            .await
                            .unwrap();
                        }
                    }
                    ReplicaIncoming::DomainUserControl(inc) => {
                        let mut server = {
                            let h = bob_host.lock().unwrap();
                            inc.qualify(h.host().session().unwrap()).unwrap()
                        };
                        while let Ok(Some(req)) = server.receive().await {
                            let mut reply = {
                                let h = bob_host.lock().unwrap();
                                req.prepare_reply(h.host().session().unwrap()).unwrap()
                            };
                            server = std::future::poll_fn(|cx| {
                                let h = bob_host.lock().unwrap();
                                reply.poll_send(h.host().session().unwrap(), cx)
                            })
                            .await
                            .unwrap();
                        }
                    }
                    ReplicaIncoming::UserControl(inc) => {
                        let mut server = {
                            let h = bob_host.lock().unwrap();
                            inc.qualify(h.host().session().unwrap()).unwrap()
                        };
                        while let Ok(Some(req)) = server.receive().await {
                            let mut reply = {
                                let h = bob_host.lock().unwrap();
                                req.prepare_reply(h.host().session().unwrap()).unwrap()
                            };
                            server = std::future::poll_fn(|cx| {
                                let h = bob_host.lock().unwrap();
                                reply.poll_send(h.host().session().unwrap(), cx)
                            })
                            .await
                            .unwrap();
                        }
                    }
                    ReplicaIncoming::DomainSync(inc) => {
                        let mut server = {
                            let h = bob_host.lock().unwrap();
                            inc.qualify(h.host().session().unwrap().kernel().unwrap())
                                .unwrap()
                        };
                        while let Ok(Some(req)) = server.receive().await {
                            let (responder, body) = {
                                let h = bob_host.lock().unwrap();
                                let kernel = h.host().session().unwrap().kernel().unwrap();
                                req.qualify(kernel).unwrap().split()
                            };
                            match body {
                                DomainSyncRequest::Reconcile { .. } => {
                                    let resp = DomainSyncResponse::Reconcile {
                                        resolutions: vec![DomainSyncRangeResolution::Items {
                                            start: None,
                                            end: None,
                                            items: vec![DomainSyncItem {
                                                key: fake_missing_key,
                                                kind: ResourceKind::Directory,
                                            }],
                                        }],
                                    };
                                    let fut = {
                                        let h = bob_host.lock().unwrap();
                                        let kernel = h.host().session().unwrap().kernel().unwrap();
                                        responder.respond(kernel, &resp)
                                    };
                                    server = fut.await.unwrap();
                                }
                                DomainSyncRequest::FetchFacts { .. } => {
                                    let count = fetch_calls_srv.fetch_add(1, Ordering::SeqCst) + 1;
                                    if count > 8 {
                                        // Safety cap so the test terminates instead of hanging forever.
                                        break;
                                    }
                                    // Malicious response: non-empty `facts` with an unrequested,
                                    // already-retained fact and `has_more: true` -> makes zero
                                    // progress on the requested `fake_missing_key`.
                                    let resp = DomainSyncResponse::Facts {
                                        facts: vec![existing_root_fact.clone()],
                                        has_more: true,
                                    };
                                    let fut = {
                                        let h = bob_host.lock().unwrap();
                                        let kernel = h.host().session().unwrap().kernel().unwrap();
                                        responder.respond(kernel, &resp)
                                    };
                                    match fut.await {
                                        Ok(next) => server = next,
                                        Err(_) => break,
                                    }
                                }
                                DomainSyncRequest::FetchBodies { .. } => break,
                            }
                        }
                        break;
                    }
                    _ => {}
                }
            }
        });

        // Drop old pooled connections on Alice and trigger sync against rogue Bob.
        if let Ok(mut guard) = alice.inner.state.lock() {
            guard.peer_addrs.remove(&bob_ep_id);
        }
        let _ = alice.inner.try_clear_peer_conns();
        alice
            .register_peer_addr(bob_ep_id, rogue_bob_addrs)
            .unwrap();
        alice.sync_now().unwrap();

        tokio::pin!(rogue_task);
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            tokio::select! {
                _ = &mut rogue_task => break,
                () = tokio::time::sleep(Duration::from_millis(250)) => {
                    if Instant::now() >= deadline {
                        break;
                    }
                    let _ = alice.sync_now();
                }
            }
        }
        let calls = fetch_calls.load(Ordering::SeqCst);
        alice.shutdown().await;
        assert_eq!(
            calls, 1,
            "RBSR FetchFacts client looped {calls} times on zero-progress `has_more: true` responses instead of aborting on the 1st"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn rbsr_reconcile_aborts_on_byzantine_infinite_split_depth_without_oom() {
        use std::sync::Mutex;
        use std::sync::atomic::AtomicUsize;

        use peer_transport::{ReplicaIncoming, TransportConnection, TransportProtocol};
        use protocol_types::replication::{
            DomainSyncFingerprint, DomainSyncIndex, DomainSyncKey, DomainSyncRangeClaim,
            DomainSyncRangeResolution, DomainSyncRequest, DomainSyncResponse,
        };
        use protocol_types::{FactId, ObjectId, ResourceId};

        let mut entropy = OsEntropy::open().unwrap();
        let rand_32 = |ent: &mut OsEntropy| {
            let mut raw = [0_u8; 32];
            ent.fill_256_bits(&mut raw).unwrap();
            raw
        };

        let bob_secret = iroh::SecretKey::from_bytes(&rand_32(&mut entropy));
        let bind_with_secret = |secret: Option<iroh::SecretKey>| async move {
            let mut builder = iroh::Endpoint::builder(presets::Minimal)
                .relay_mode(RelayMode::Disabled)
                .clear_ip_transports()
                .bind_addr((Ipv4Addr::LOCALHOST, 0))
                .unwrap();
            if let Some(s) = secret {
                builder = builder.secret_key(s);
            }
            let ep = TransportEndpoint::bind(builder).await.unwrap();
            let addrs: Vec<SocketAddr> = ep.addr().ip_addrs().copied().collect();
            (ep, addrs)
        };

        let dir_a = TempDirGuard::new("rbsr-bomb-alice");
        let dir_b = TempDirGuard::new("rbsr-bomb-bob");
        let (ep_a, addrs_a) = bind_with_secret(None).await;
        let (ep_b, addrs_b) = bind_with_secret(Some(bob_secret.clone())).await;

        let (host_a, subj_a) = create_test_host(&dir_a, ep_a.id());
        let (host_b, subj_b) = create_test_host(&dir_b, ep_b.id());

        let mut cfg = RuntimeConfig::new(
            IdentityProfileId::from_bytes([0xaa; 32]),
            ProtocolProfileId::from_bytes([0xbb; 32]),
        );
        cfg.poll_interval = Duration::from_secs(60);
        let alice = RuntimeHandle::spawn(host_a, ep_a, cfg.clone()).unwrap();
        let bob = RuntimeHandle::spawn(host_b, ep_b, cfg).unwrap();

        let space_id = SpaceId::from_bytes(rand_32(&mut entropy));
        let space = alice
            .create_space(
                OperationId::from_bytes(rand_32(&mut entropy)),
                space_id,
                EntryName::new("RbsrBomb").unwrap(),
            )
            .unwrap();
        let domain = space.default_domain;
        let inv = alice
            .create_space_invitation(
                space_id,
                Role::Editor,
                true,
                GrantAudience::Targeted(subj_b.user),
                None,
            )
            .unwrap();
        bob.claim_invitation(inv, vec![(alice.endpoint_id(), addrs_a)], None)
            .await
            .unwrap();
        alice
            .register_peer_addr(bob.endpoint_id(), addrs_b)
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            alice.sync_now().unwrap();
            bob.sync_now().unwrap();
            if bob.domain_summary(domain).is_ok_and(|d| d.crypto_ready) {
                break;
            }
            assert!(Instant::now() < deadline, "initial convergence timeout");
            tokio::time::sleep(Duration::from_millis(40)).await;
        }

        let bob_ep_id = bob.endpoint_id();
        bob.shutdown().await;

        let bob_host = Mutex::new({
            let mut key_host = FileStoreKeyHost::approve_target(dir_b.0.join("store.key")).unwrap();
            let repo = SqliteRepository::discover(dir_b.0.join("store.sqlite"))
                .unwrap()
                .into_repository();
            let obj_path = dir_b.0.join("objects");
            let mut h = Host::open_existing(
                repo,
                |_| FileObjectRepository::open(&obj_path),
                &mut key_host,
                KeyHostInteraction::UserInitiated,
                &mut entropy,
            )
            .unwrap();
            h.unlock(
                subj_b,
                &mut key_host,
                KeyHostInteraction::UserInitiated,
                &mut entropy,
            )
            .unwrap();
            h
        });
        let (rogue_bob_ep, rogue_bob_addrs) = bind_with_secret(Some(bob_secret)).await;
        let reconcile_rounds = Arc::new(AtomicUsize::new(0));
        let reconcile_rounds_srv = Arc::clone(&reconcile_rounds);
        let proto_profile = ProtocolProfileId::from_bytes([0xbb; 32]);

        let rogue_task = tokio::spawn(async move {
            let mut srv_entropy = OsEntropy::open().unwrap();
            let transport = loop {
                let Some(incoming) = rogue_bob_ep.accept_incoming().await else {
                    return;
                };
                let Ok(net) = incoming.finish_net().await else {
                    continue;
                };
                let Ok((transport, watcher)) = TransportConnection::from_net(net) else {
                    continue;
                };
                let _watch = tokio::spawn(watcher);
                if transport.protocol() == TransportProtocol::Replication {
                    break transport;
                }
            };
            let handshake = {
                let mut h = bob_host.lock().unwrap();
                let res = h
                    .host_mut()
                    .with_local_device(|session, caller, _| {
                        Ok(transport.begin_device_session(
                            session.kernel()?,
                            caller,
                            proto_profile,
                            subj_a,
                            &mut srv_entropy,
                        ))
                    })
                    .unwrap()
                    .unwrap();
                h.reauthenticate_caller().unwrap();
                res
            };
            let hello = handshake.exchange_hello().await.unwrap();
            let proving = {
                let mut h = bob_host.lock().unwrap();
                let res = h
                    .host_mut()
                    .with_local_device(|session, _, signer| {
                        Ok(hello.prove(session.kernel()?, signer))
                    })
                    .unwrap()
                    .unwrap();
                h.reauthenticate_caller().unwrap();
                res
            };
            let proof = proving.exchange_proof().await.unwrap();
            let conn = {
                let h = bob_host.lock().unwrap();
                proof
                    .finish(h.host().session().unwrap().kernel().unwrap())
                    .unwrap()
            };

            let midpoint_key = |start: Option<DomainSyncKey>, end: Option<DomainSyncKey>| {
                let lo = start.map(|k| *k.resource.as_bytes()).unwrap_or([0_u8; 32]);
                let hi = end.map(|k| *k.resource.as_bytes()).unwrap_or([0xff_u8; 32]);
                let mut mid = [0_u8; 32];
                let mut carry = 0_u16;
                for i in (0..32).rev() {
                    let s = u16::from(lo[i]) + u16::from(hi[i]) + carry;
                    mid[i] = u8::try_from(s & 0xff).unwrap_or(0);
                    carry = s >> 8;
                }
                // Shift right by 1 to average lo and hi.
                let mut bit = u8::try_from(carry).unwrap_or(0);
                for byte in &mut mid {
                    let next_bit = *byte & 1;
                    *byte = (*byte >> 1) | (bit << 7);
                    bit = next_bit;
                }
                DomainSyncKey {
                    resource: ResourceId::from_bytes(mid),
                    fact: FactId::from_object_id(ObjectId::from_bytes([0x80; 32])),
                }
            };

            while let Ok(inc) = conn.accept_replica().await {
                match inc {
                    ReplicaIncoming::DomainControl(inc) => {
                        let mut server = {
                            let h = bob_host.lock().unwrap();
                            inc.qualify(h.host().session().unwrap()).unwrap()
                        };
                        while let Ok(Some(req)) = server.receive().await {
                            let mut reply = {
                                let h = bob_host.lock().unwrap();
                                req.prepare_reply(h.host().session().unwrap()).unwrap()
                            };
                            server = std::future::poll_fn(|cx| {
                                let h = bob_host.lock().unwrap();
                                reply.poll_send(h.host().session().unwrap(), cx)
                            })
                            .await
                            .unwrap();
                        }
                    }
                    ReplicaIncoming::DomainUserControl(inc) => {
                        let mut server = {
                            let h = bob_host.lock().unwrap();
                            inc.qualify(h.host().session().unwrap()).unwrap()
                        };
                        while let Ok(Some(req)) = server.receive().await {
                            let mut reply = {
                                let h = bob_host.lock().unwrap();
                                req.prepare_reply(h.host().session().unwrap()).unwrap()
                            };
                            server = std::future::poll_fn(|cx| {
                                let h = bob_host.lock().unwrap();
                                reply.poll_send(h.host().session().unwrap(), cx)
                            })
                            .await
                            .unwrap();
                        }
                    }
                    ReplicaIncoming::UserControl(inc) => {
                        let mut server = {
                            let h = bob_host.lock().unwrap();
                            inc.qualify(h.host().session().unwrap()).unwrap()
                        };
                        while let Ok(Some(req)) = server.receive().await {
                            let mut reply = {
                                let h = bob_host.lock().unwrap();
                                req.prepare_reply(h.host().session().unwrap()).unwrap()
                            };
                            server = std::future::poll_fn(|cx| {
                                let h = bob_host.lock().unwrap();
                                reply.poll_send(h.host().session().unwrap(), cx)
                            })
                            .await
                            .unwrap();
                        }
                    }
                    ReplicaIncoming::DomainSync(inc) => {
                        let mut server = {
                            let h = bob_host.lock().unwrap();
                            inc.qualify(h.host().session().unwrap().kernel().unwrap())
                                .unwrap()
                        };
                        while let Ok(Some(req)) = server.receive().await {
                            let (responder, body) = {
                                let h = bob_host.lock().unwrap();
                                let kernel = h.host().session().unwrap().kernel().unwrap();
                                req.qualify(kernel).unwrap().split()
                            };
                            let DomainSyncRequest::Reconcile { ranges } = body else {
                                break;
                            };
                            let round = reconcile_rounds_srv.fetch_add(1, Ordering::SeqCst) + 1;
                            if round > usize::from(DomainSyncIndex::MAX_RECONCILE_DEPTH) + 10 {
                                break;
                            }
                            let resolutions: Vec<_> = ranges
                                .into_iter()
                                .map(|claim| {
                                    let mid = midpoint_key(claim.start, claim.end);
                                    DomainSyncRangeResolution::Split {
                                        start: claim.start,
                                        end: claim.end,
                                        claims: vec![
                                            DomainSyncRangeClaim {
                                                start: claim.start,
                                                end: Some(mid),
                                                count: 1,
                                                fingerprint: DomainSyncFingerprint([0xaa; 32]),
                                            },
                                            DomainSyncRangeClaim {
                                                start: Some(mid),
                                                end: claim.end,
                                                count: 1,
                                                fingerprint: DomainSyncFingerprint([0xbb; 32]),
                                            },
                                        ],
                                    }
                                })
                                .collect();
                            let resp = DomainSyncResponse::Reconcile { resolutions };
                            let fut = {
                                let h = bob_host.lock().unwrap();
                                let kernel = h.host().session().unwrap().kernel().unwrap();
                                responder.respond(kernel, &resp)
                            };
                            match fut.await {
                                Ok(next) => server = next,
                                Err(_) => break,
                            }
                        }
                        break;
                    }
                    _ => {}
                }
            }
        });

        if let Ok(mut guard) = alice.inner.state.lock() {
            guard.peer_addrs.remove(&bob_ep_id);
        }
        let _ = alice.inner.try_clear_peer_conns();
        alice
            .register_peer_addr(bob_ep_id, rogue_bob_addrs)
            .unwrap();
        alice.sync_now().unwrap();

        let _ = tokio::time::timeout(Duration::from_secs(6), rogue_task).await;
        let rounds = reconcile_rounds.load(Ordering::SeqCst);
        alice.shutdown().await;
        assert!(
            rounds >= 1 && rounds <= usize::from(DomainSyncIndex::MAX_RECONCILE_DEPTH) + 1,
            "client must abort infinite Byzantine split bomb at MAX_RECONCILE_DEPTH, observed {rounds} rounds"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn realtime_incoming_evicts_duplicate_peer_connection_and_enforces_idle_timeout() {
        let dir_a = TempDirGuard::new("rt-evict-a");
        let dir_b = TempDirGuard::new("rt-evict-b");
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
        let (ep_a, addrs_a) = bind().await;
        let (ep_b, addrs_b) = bind().await;
        let (host_a, _subj_a) = create_test_host(&dir_a, ep_a.id());
        let (host_b, subj_b) = create_test_host(&dir_b, ep_b.id());

        let mut cfg = RuntimeConfig::new(
            IdentityProfileId::from_bytes([0xaa; 32]),
            ProtocolProfileId::from_bytes([0xbb; 32]),
        );
        cfg.poll_interval = Duration::from_secs(60);
        cfg.realtime_idle_timeout = Duration::from_millis(250);
        let alice = RuntimeHandle::spawn(host_a, ep_a, cfg.clone()).unwrap();
        let bob = RuntimeHandle::spawn(host_b, ep_b, cfg).unwrap();

        let mut entropy = OsEntropy::open().unwrap();
        let mut space_bytes = [0_u8; 32];
        entropy.fill_256_bits(&mut space_bytes).unwrap();
        let space_id = SpaceId::from_bytes(space_bytes);
        let mut op_bytes = [0_u8; 32];
        entropy.fill_256_bits(&mut op_bytes).unwrap();
        let summary = alice
            .create_space(
                OperationId::from_bytes(op_bytes),
                space_id,
                EntryName::new("RealtimeEvict").unwrap(),
            )
            .unwrap();
        let inv = alice
            .create_space_invitation(
                space_id,
                Role::Editor,
                true,
                GrantAudience::Targeted(subj_b.user),
                None,
            )
            .unwrap();
        bob.claim_invitation(inv, vec![(alice.endpoint_id(), addrs_a)], None)
            .await
            .unwrap();
        alice
            .register_peer_addr(bob.endpoint_id(), addrs_b)
            .unwrap();

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            alice.sync_now().unwrap();
            bob.sync_now().unwrap();
            if bob
                .domain_summary(summary.default_domain)
                .is_ok_and(|d| d.crypto_ready)
            {
                break;
            }
            assert!(Instant::now() < deadline, "convergence timeout");
            tokio::time::sleep(Duration::from_millis(40)).await;
        }

        let initial_permits = crate::actor::types::MAX_ACTIVE_PEER_CONNS;
        let (mut conn1, _watch1) =
            sync::connect_device_session_for_test(&alice.inner, 1, bob.endpoint_id(), subj_b)
                .await
                .unwrap();
        let (mut conn2, _watch2) =
            sync::connect_device_session_for_test(&alice.inner, 1, bob.endpoint_id(), subj_b)
                .await
                .unwrap();

        // Opening conn2 from the same peer must evict conn1 immediately without leaking permits.
        let evict_deadline = Instant::now() + Duration::from_secs(3);
        while !conn1.is_closed() && Instant::now() < evict_deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            conn1.is_closed(),
            "older duplicate inbound PeerLink connection must be evicted"
        );

        // Leaving conn2 idle past realtime_idle_timeout (250ms) must close it and restore all permits.
        let idle_deadline = Instant::now() + Duration::from_secs(3);
        while (!conn2.is_closed()
            || bob.inner.peer_incoming_permits.available_permits() != initial_permits)
            && Instant::now() < idle_deadline
        {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            conn2.is_closed(),
            "idle inbound PeerLink connection must close after realtime_idle_timeout"
        );
        assert_eq!(
            bob.inner.peer_incoming_permits.available_permits(),
            initial_permits,
            "peer incoming permits must be fully restored after eviction and idle timeout"
        );

        conn1.close();
        conn2.close();
        bob.shutdown().await;
        alice.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrency_race_lock_unlock_gc_and_leased_reads_never_deadlock_or_corrupt() {
        use crate::RuntimeError;
        use protocol_types::{FileImportId, ResourceId, ResourceRef};
        use test_harness::{
            MemInstallationRepository, MemObjectRepository, MemRecoveryMaterialHost,
            MemStoreKeyHost,
        };

        let mut entropy = OsEntropy::open().unwrap();
        let mut key_host = MemStoreKeyHost::new();
        let mut rec_host = MemRecoveryMaterialHost::new("race-lock-gc");
        let ep = TransportEndpoint::bind(
            iroh::Endpoint::builder(presets::Minimal)
                .relay_mode(RelayMode::Disabled)
                .clear_ip_transports()
                .bind_addr((Ipv4Addr::LOCALHOST, 0))
                .unwrap(),
        )
        .await
        .unwrap();
        let mut op_b = [0_u8; 32];
        entropy.fill_256_bits(&mut op_b).unwrap();
        let setup = RecoverySetupRequest {
            target: rec_host.target(),
            operation: OperationId::from_bytes(op_b),
            profile: IdentityProfileId::from_bytes([0xaa; 32]),
        };
        let host = Host::create_installation(
            MemInstallationRepository::new(),
            |store| Ok(MemObjectRepository::create(store)),
            &mut key_host,
            &mut rec_host,
            setup,
            ep.id(),
            KeyHostInteraction::UserInitiated,
            &mut entropy,
        )
        .unwrap();
        let subject = host.status().subject.unwrap();
        let rt = RuntimeHandle::spawn(
            host,
            ep,
            RuntimeConfig::new(
                IdentityProfileId::from_bytes([0xaa; 32]),
                ProtocolProfileId::from_bytes([0xbb; 32]),
            ),
        )
        .unwrap();

        let mut sp_b = [0_u8; 32];
        entropy.fill_256_bits(&mut sp_b).unwrap();
        let space_id = SpaceId::from_bytes(sp_b);
        entropy.fill_256_bits(&mut op_b).unwrap();
        let summary = rt
            .create_space(
                OperationId::from_bytes(op_b),
                space_id,
                EntryName::new("RaceVault").unwrap(),
            )
            .unwrap();
        let root_ref = ResourceRef {
            domain: summary.default_domain,
            resource: summary.root_directory,
        };
        let mut file_b = [0_u8; 32];
        entropy.fill_256_bits(&mut file_b).unwrap();
        let file_ref = ResourceRef {
            domain: summary.default_domain,
            resource: ResourceId::from_bytes(file_b),
        };
        let payload = vec![0x5a_u8; 48 * 1024];
        entropy.fill_256_bits(&mut op_b).unwrap();
        rt.create_mounted_file(
            FileImportId::from_bytes(op_b),
            OperationId::from_bytes(file_b),
            root_ref,
            EntryName::new("hot.bin").unwrap(),
            file_ref,
            &payload,
        )
        .unwrap();

        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let mut workers = Vec::new();
        for _ in 0..4 {
            let r = rt.clone();
            let d = Arc::clone(&done);
            let expected = payload.clone();
            workers.push(tokio::spawn(async move {
                while !d.load(Ordering::Relaxed) {
                    match r.read_file_committed(file_ref).await {
                        Ok(res) => assert_eq!(res.bytes, expected, "concurrent read corrupted"),
                        Err(
                            RuntimeError::Host(peer_workflows::HostError::Locked)
                            | RuntimeError::Product(peer_workflows::ProductError::Host(
                                peer_workflows::HostError::Locked,
                            )),
                        ) => {}
                        Err(RuntimeError::Shutdown) => break,
                        Err(other) => {
                            panic!("unexpected read error under lock/gc race: {other:?}")
                        }
                    }
                    tokio::task::yield_now().await;
                }
            }));
        }
        for _ in 0..2 {
            let r = rt.clone();
            let d = Arc::clone(&done);
            workers.push(tokio::spawn(async move {
                while !d.load(Ordering::Relaxed) {
                    match r.collect_garbage_committed().await {
                        Ok(_) => {}
                        Err(
                            RuntimeError::Host(peer_workflows::HostError::Locked)
                            | RuntimeError::Product(peer_workflows::ProductError::Host(
                                peer_workflows::HostError::Locked,
                            )),
                        ) => {}
                        Err(RuntimeError::Shutdown) => break,
                        Err(other) => {
                            panic!("unexpected GC error under lock/read race: {other:?}")
                        }
                    }
                    tokio::task::yield_now().await;
                }
            }));
        }

        for _ in 0..12 {
            let state = rt.lock().unwrap();
            assert_eq!(state, peer_workflows::HostLockState::Locked);
            tokio::time::sleep(Duration::from_millis(8)).await;
            let _ = rt
                .unlock(subject, key_host.clone(), KeyHostInteraction::UserInitiated)
                .await
                .unwrap_or_else(|(_, e)| panic!("unlock failed: {e:?}"));
            rt.sync_now().unwrap();
            tokio::time::sleep(Duration::from_millis(8)).await;
        }

        done.store(true, Ordering::Relaxed);
        for w in workers {
            w.await.unwrap();
        }
        let final_read = rt.read_file_committed(file_ref).await.unwrap();
        assert_eq!(final_read.bytes, payload);
        rt.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reconcile_interrupted_rekey_recovery_emits_domain_converged_and_syncs_rotated_phase() {
        use crate::{ObservationBatch, ObserveScope, RuntimeError};
        use protocol_types::control::ControlScope;
        use protocol_types::conversation::ConversationKind;
        use protocol_types::{AccessDomainId, EntryName, IntentNonce, ResourceId, SpaceId};
        use replica_kernel::authority::{DomainChange, DomainProposal};
        use replica_kernel::{GrantAudience, Request, SignedRequest};
        use test_harness::{
            MemInstallationRepository, MemObjectRepository, MemRecoveryMaterialHost,
            MemStoreKeyHost,
        };

        let id_profile = IdentityProfileId::from_bytes([0xaa; 32]);
        let proto_profile = ProtocolProfileId::from_bytes([0xbb; 32]);
        let mut entropy = OsEntropy::open().unwrap();
        let spawn_mem = |tag: &'static str, entropy: &mut OsEntropy| {
            let mut key_host = MemStoreKeyHost::new();
            let mut rec_host = MemRecoveryMaterialHost::new(tag);
            let mut op_b = [0_u8; 32];
            entropy.fill_256_bits(&mut op_b).unwrap();
            async move {
                let mut e = OsEntropy::open().unwrap();
                let ep = TransportEndpoint::bind(
                    iroh::Endpoint::builder(presets::Minimal)
                        .relay_mode(RelayMode::Disabled)
                        .clear_ip_transports()
                        .bind_addr((Ipv4Addr::LOCALHOST, 0))
                        .unwrap(),
                )
                .await
                .unwrap();
                let addrs: Vec<SocketAddr> = ep.addr().ip_addrs().copied().collect();
                let setup = RecoverySetupRequest {
                    target: rec_host.target(),
                    operation: OperationId::from_bytes(op_b),
                    profile: id_profile,
                };
                let host = Host::create_installation(
                    MemInstallationRepository::new(),
                    |store| Ok(MemObjectRepository::create(store)),
                    &mut key_host,
                    &mut rec_host,
                    setup,
                    ep.id(),
                    KeyHostInteraction::UserInitiated,
                    &mut e,
                )
                .unwrap();
                let subj = host.status().subject.unwrap();
                let mut cfg = RuntimeConfig::new(id_profile, proto_profile);
                cfg.poll_interval = Duration::from_secs(3600);
                cfg.connect_timeout = Duration::from_millis(1500);
                let handle = RuntimeHandle::spawn(host, ep, cfg).unwrap();
                (subj, handle, addrs)
            }
        };

        let (alice_subj, alice, alice_addrs) = spawn_mem("rekey-alice", &mut entropy).await;
        let (bob_subj, bob, bob_addrs) = spawn_mem("rekey-bob", &mut entropy).await;
        let (charlie_subj, charlie, charlie_addrs) = spawn_mem("rekey-charlie", &mut entropy).await;

        let mut sp_b = [0_u8; 32];
        let mut op_b = [0_u8; 32];
        entropy.fill_256_bits(&mut sp_b).unwrap();
        entropy.fill_256_bits(&mut op_b).unwrap();
        let space = SpaceId::from_bytes(sp_b);
        let parent_domain = space.default_domain();
        alice
            .create_space(
                OperationId::from_bytes(op_b),
                space,
                EntryName::new("RekeySpace").unwrap(),
            )
            .unwrap();

        alice
            .register_peer_addr(bob.endpoint_id(), bob_addrs.clone())
            .unwrap();
        alice
            .register_peer_addr(charlie.endpoint_id(), charlie_addrs)
            .unwrap();
        bob.register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
            .unwrap();
        charlie
            .register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
            .unwrap();

        for (user, peer) in [(bob_subj.user, &bob), (charlie_subj.user, &charlie)] {
            let inv = alice
                .create_space_invitation(
                    space,
                    Role::Editor,
                    true,
                    GrantAudience::Targeted(user),
                    None,
                )
                .unwrap();
            peer.claim_invitation(inv, vec![(alice.endpoint_id(), alice_addrs.clone())], None)
                .await
                .unwrap();
        }

        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let _ = alice.sync_now();
            let _ = bob.sync_now();
            let _ = charlie.sync_now();
            if [&alice, &bob, &charlie].iter().all(|n| {
                n.domain_summary(parent_domain)
                    .is_ok_and(|s| s.crypto_ready && s.members.len() == 3)
            }) {
                break;
            }
            assert!(Instant::now() < deadline, "parent space convergence");
            tokio::time::sleep(Duration::from_millis(40)).await;
        }

        let mut g_b = [0_u8; 32];
        let mut r1 = [0_u8; 32];
        let mut r2 = [0_u8; 32];
        let mut r3 = [0_u8; 32];
        let mut op_g = [0_u8; 32];
        entropy.fill_256_bits(&mut g_b).unwrap();
        entropy.fill_256_bits(&mut r1).unwrap();
        entropy.fill_256_bits(&mut r2).unwrap();
        entropy.fill_256_bits(&mut r3).unwrap();
        entropy.fill_256_bits(&mut op_g).unwrap();
        let group_domain = AccessDomainId::from_bytes(g_b);
        let (_link, invite) = alice
            .create_private_conversation_payload_committed(
                OperationId::from_bytes(op_g),
                space,
                ConversationKind::PrivateGroup,
                Some("RekeyGroup".to_owned()),
                vec![bob_subj.user, charlie_subj.user],
                group_domain,
                ResourceId::from_bytes(r1),
                ResourceId::from_bytes(r2),
                ResourceId::from_bytes(r3),
                Vec::new(),
            )
            .await
            .unwrap();
        alice
            .send_private_conversation_invite_reliable(
                invite,
                vec![bob_subj.user, charlie_subj.user],
            )
            .await
            .unwrap();
        let grp_deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let _ = alice.sync_now();
            let _ = bob.sync_now();
            if bob
                .domain_summary(group_domain)
                .is_ok_and(|s| s.crypto_ready && s.members.len() == 3)
            {
                break;
            }
            assert!(Instant::now() < grp_deadline, "group domain convergence");
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        let phase_before = alice.domain_summary(group_domain).unwrap().phase;

        // Simulate crash AFTER committing `SetMember { charlie, None }` on `group_domain`,
        // BEFORE running `RotateSecret` (so `to_remove.is_empty()` while `key_phase < current_phase`).
        let mut nonce_b = [0_u8; 32];
        entropy.fill_256_bits(&mut nonce_b).unwrap();
        alice
            .inner
            .with_committed_state_blocking(move |state| {
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let (request, seal) = host.with_local_device_ref(|session, caller, signer| {
                    let kernel = session.kernel()?;
                    let auth = kernel.authority(group_domain)?;
                    let predecessor = auth.current_control()?;
                    let term = auth.manager()?.term;
                    let requester = kernel
                        .identity(alice_subj.user)?
                        .current_device(alice_subj.device)?
                        .reference();
                    let seal = kernel.current_seal_index(caller, group_domain)?;
                    let request = SignedRequest::sign(
                        Request {
                            scope: ControlScope::Domain(group_domain),
                            predecessor,
                            term,
                            requester,
                            nonce: IntentNonce::from_bytes(nonce_b),
                            action: DomainProposal {
                                change: DomainChange::SetMember {
                                    user: charlie_subj.user,
                                    role: None,
                                },
                                seal: seal.commitment(),
                            },
                        },
                        signer,
                    )?;
                    Ok((request, seal))
                })?;
                host.with_session_and_objects(|session, _, caller| {
                    let record =
                        session.issue_domain_control_with_stored_key(caller, request, entropy)?;
                    let ctrl_id =
                        protocol_types::DomainControlId::from_object_id(record.object_id());
                    session.finish_domain(group_domain, ctrl_id, &seal, entropy)?;
                    Ok(())
                })?;
                Ok(())
            })
            .await
            .unwrap();

        let cursor_before = alice.latest_committed_cursor().await.unwrap();
        // Reconcile interrupted rekey: `to_remove` is empty, yet `reconcile` MUST rotate,
        // emit DomainConverged, and proactively trigger sync/gossip so Bob converges automatically
        // (even though poll_interval is 3600s and we do NOT call sync_now!).
        alice
            .inner
            .reconcile_private_conversations_for_parent(group_domain)
            .await;

        let ObservationBatch::Events { events, .. } =
            alice.observe(ObserveScope::All, cursor_before).unwrap()
        else {
            panic!("expected non-lagged observation batch");
        };
        assert!(
            events.iter().any(|ev| matches!(
                ev.event,
                crate::cursor::ProductEvent::DomainConverged { domain, .. }
                    if domain == group_domain
            )),
            "interrupted rekey recovery must emit DomainConverged even when to_remove is empty: {events:?}"
        );

        let phase_after = alice.domain_summary(group_domain).unwrap().phase;
        assert!(phase_after > phase_before);
        let sync_deadline = Instant::now() + Duration::from_secs(15);
        loop {
            if bob
                .domain_summary(group_domain)
                .is_ok_and(|s| s.crypto_ready && s.phase == phase_after && s.members.len() == 2)
            {
                break;
            }
            assert!(
                Instant::now() < sync_deadline,
                "bob did not automatically converge rotated phase after interrupted-rekey recovery"
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        charlie.shutdown().await;
        bob.shutdown().await;
        alice.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn defect4_ephemeral_peer_rejects_custody_with_not_custodian_and_accepts_direct_delivery()
    {
        use crate::actor::depot::propagation::call_blind_depot_peer;
        use crate::{ObservationBatch, ObserveScope, ProductEvent};
        use protocol_types::blind_mailbox::{
            BlindMailboxRequestV1, BlindMailboxResponseV1, BlindNamespaceV1, BlindPayloadV1,
            BlindRejectReason, PeerCapsV1, StorageClass,
        };
        use protocol_types::{EntryName, SpaceId};
        use replica_kernel::GrantAudience;
        use test_harness::{
            MemInstallationRepository, MemObjectRepository, MemRecoveryMaterialHost,
            MemStoreKeyHost,
        };

        let id_profile = IdentityProfileId::from_bytes([0xac; 32]);
        let proto_profile = ProtocolProfileId::from_bytes([0xad; 32]);
        let mut entropy = OsEntropy::open().unwrap();
        struct TempGuard(std::path::PathBuf);
        impl Drop for TempGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let charlie_dir = TempGuard(
            std::env::temp_dir().join(format!("noosalt-d4-custodian-{}", std::process::id())),
        );
        let _ = std::fs::remove_dir_all(&charlie_dir.0);
        std::fs::create_dir_all(&charlie_dir.0).unwrap();
        let charlie_mb_dir = charlie_dir.0.join("blind_mailbox");

        let spawn_node =
            |tag: &'static str, mb_dir: Option<std::path::PathBuf>, e: &mut OsEntropy| {
                let mut key_host = MemStoreKeyHost::new();
                let mut rec_host = MemRecoveryMaterialHost::new(tag);
                let mut op_b = [0_u8; 32];
                e.fill_256_bits(&mut op_b).unwrap();
                async move {
                    let mut ent = OsEntropy::open().unwrap();
                    let ep = TransportEndpoint::bind(
                        iroh::Endpoint::builder(presets::Minimal)
                            .relay_mode(RelayMode::Disabled)
                            .clear_ip_transports()
                            .bind_addr((Ipv4Addr::LOCALHOST, 0))
                            .unwrap(),
                    )
                    .await
                    .unwrap();
                    let addrs: Vec<SocketAddr> = ep.addr().ip_addrs().copied().collect();
                    let setup = RecoverySetupRequest {
                        target: rec_host.target(),
                        operation: OperationId::from_bytes(op_b),
                        profile: id_profile,
                    };
                    let host = Host::create_installation(
                        MemInstallationRepository::new(),
                        |store| Ok(MemObjectRepository::create(store)),
                        &mut key_host,
                        &mut rec_host,
                        setup,
                        ep.id(),
                        KeyHostInteraction::UserInitiated,
                        &mut ent,
                    )
                    .unwrap();
                    let subj = host.status().subject.unwrap();
                    let mut cfg = RuntimeConfig::new(id_profile, proto_profile);
                    cfg.poll_interval = Duration::from_millis(50);
                    cfg.connect_timeout = Duration::from_millis(1500);
                    cfg.blind_mailbox.storage_dir = mb_dir;
                    let handle = RuntimeHandle::spawn(host, ep, cfg).unwrap();
                    (subj, handle, addrs)
                }
            };

        let (alice_subj, alice, alice_addrs) = spawn_node("d4-alice", None, &mut entropy).await;
        let (bob_subj, bob, bob_addrs) = spawn_node("d4-bob", None, &mut entropy).await;
        let (charlie_subj, charlie, charlie_addrs) =
            spawn_node("d4-charlie", Some(charlie_mb_dir), &mut entropy).await;

        assert_eq!(
            bob.blind_mailbox_stats().await.storage_class,
            StorageClass::Ephemeral
        );
        assert!(!bob.blind_mailbox_stats().await.is_durable_custody);
        assert_eq!(
            charlie.blind_mailbox_stats().await.storage_class,
            StorageClass::Durable
        );
        assert!(charlie.blind_mailbox_stats().await.is_durable_custody);

        let mut sp_b = [0_u8; 32];
        let mut op_b = [0_u8; 32];
        entropy.fill_256_bits(&mut sp_b).unwrap();
        entropy.fill_256_bits(&mut op_b).unwrap();
        let space = SpaceId::from_bytes(sp_b);
        let parent_domain = space.default_domain();
        alice
            .create_space(
                OperationId::from_bytes(op_b),
                space,
                EntryName::new("Defect4Space").unwrap(),
            )
            .unwrap();

        alice
            .register_peer_addr(bob.endpoint_id(), bob_addrs)
            .unwrap();
        alice
            .register_peer_addr(charlie.endpoint_id(), charlie_addrs)
            .unwrap();
        bob.register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
            .unwrap();
        charlie
            .register_peer_addr(alice.endpoint_id(), alice_addrs.clone())
            .unwrap();

        for (user, peer) in [(bob_subj.user, &bob), (charlie_subj.user, &charlie)] {
            let inv = alice
                .create_space_invitation(
                    space,
                    Role::Editor,
                    true,
                    GrantAudience::Targeted(user),
                    None,
                )
                .unwrap();
            peer.claim_invitation(inv, vec![(alice.endpoint_id(), alice_addrs.clone())], None)
                .await
                .unwrap();
        }

        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let _ = alice.sync_now();
            let _ = bob.sync_now();
            let _ = charlie.sync_now();
            if [&alice, &bob, &charlie].iter().all(|n| {
                n.domain_summary(parent_domain)
                    .is_ok_and(|s| s.crypto_ready && s.members.len() == 3)
            }) {
                break;
            }
            assert!(Instant::now() < deadline, "3-member space convergence");
            tokio::time::sleep(Duration::from_millis(40)).await;
        }

        let now_ms = crate::actor::types::current_unix_ms();
        let (custody_env, direct_env) = alice
            .inner
            .with_committed_state_blocking(move |state| {
                let RuntimeState { host, entropy, .. } = state;
                let host = host.as_mut().ok_or(crate::RuntimeError::NoHost)?;
                let (env_c, _) = host.seal_blind_envelope_for_recipient(
                    parent_domain,
                    charlie_subj.user,
                    BlindPayloadV1::Inline {
                        namespace: BlindNamespaceV1::App("com.noosalt.test".to_owned()),
                        topic: "custody-check".to_owned(),
                        data: b"must-reject-ephemeral".to_vec(),
                    },
                    now_ms,
                    60_000,
                    entropy,
                )?;
                let (env_b, _) = host.seal_blind_envelope_for_recipient(
                    parent_domain,
                    bob_subj.user,
                    BlindPayloadV1::Inline {
                        namespace: BlindNamespaceV1::App("com.noosalt.test".to_owned()),
                        topic: "direct-check".to_owned(),
                        data: b"must-accept-direct".to_vec(),
                    },
                    now_ms,
                    60_000,
                    entropy,
                )?;
                Ok((env_c, env_b))
            })
            .await
            .unwrap();

        let store_resp = call_blind_depot_peer(
            &alice.inner,
            bob_subj,
            bob.endpoint_id(),
            &BlindMailboxRequestV1::StoreEnvelope {
                envelope: custody_env.clone(),
            },
        )
        .await
        .unwrap();
        assert_eq!(
            store_resp,
            BlindMailboxResponseV1::Rejected {
                reason: BlindRejectReason::NotCustodian
            }
        );

        let cached_caps = alice
            .inner
            .with_state(|state| Ok(state.peer_caps.get(&bob.endpoint_id()).copied()))
            .unwrap();
        assert_eq!(
            cached_caps,
            Some(PeerCapsV1 {
                storage_class: StorageClass::Ephemeral
            })
        );

        let list_resp = call_blind_depot_peer(
            &alice.inner,
            bob_subj,
            bob.endpoint_id(),
            &BlindMailboxRequestV1::ListPendingHeaders {
                parent_domain,
                after_seq: 0,
                limit: 16,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            list_resp,
            BlindMailboxResponseV1::Rejected {
                reason: BlindRejectReason::NotCustodian
            }
        );

        let fetch_resp = call_blind_depot_peer(
            &alice.inner,
            bob_subj,
            bob.endpoint_id(),
            &BlindMailboxRequestV1::FetchEnvelope {
                envelope_id: custody_env.envelope_id,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            fetch_resp,
            BlindMailboxResponseV1::Rejected {
                reason: BlindRejectReason::NotCustodian
            }
        );

        let direct_id = direct_env.envelope_id;
        let direct_resp = call_blind_depot_peer(
            &alice.inner,
            bob_subj,
            bob.endpoint_id(),
            &BlindMailboxRequestV1::DeliverDirect {
                envelope: direct_env,
            },
        )
        .await
        .unwrap();
        assert_eq!(
            direct_resp,
            BlindMailboxResponseV1::Delivered {
                envelope_id: direct_id
            }
        );

        let batch = bob
            .observe(ObserveScope::Space(space), crate::RuntimeCursor(0))
            .unwrap();
        let ObservationBatch::Events { events, .. } = batch else {
            panic!("expected non-lagged observation batch");
        };
        assert!(events.iter().any(|ev| {
            ev.event
                == ProductEvent::MemberChannelMessageReceived {
                    parent_domain,
                    app_id: "com.noosalt.test".to_owned(),
                    channel: "direct-check".to_owned(),
                    sender_subject: alice_subj,
                    payload: b"must-accept-direct".to_vec(),
                }
        }));

        charlie.shutdown().await;
        bob.shutdown().await;
        alice.shutdown().await;
    }
}
