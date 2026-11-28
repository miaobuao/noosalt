#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use node_substrate::hal::{EnvPort, KeyPort, KvNamespace, KvWriteOp, RawStorePort};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, AdmissionOrigin, BaseWritePolicy, BlobCompressionPolicy, BoundedCanonicalSet,
    DagPolicy, DeviceIdentity, DomainControlOp, DomainControlRecordV1, DomainGenesisV1,
    DomainTopology, EndpointId, HalError, LocalNode, MAX_MERGEABLE_PARENTS,
    MAX_RETAINED_REFS_PER_RECORD, NodeError, ObjectFlags, ObjectGenesisV1, ObjectNonce,
    PhaseSecret, RecordContextV1, RecordId, RecordPayloadV1, RecordPlaintextV1,
    RetentionPinRequest, RetentionRef, SignedRecordV1, StorageEpoch, TypeId, UserIdentity,
    WritePolicy, derive_phase_secret_commit,
};

fn block_on<F: Future>(fut: F) -> F::Output {
    let mut cx = Context::from_waker(Waker::noop());
    let mut pinned = Box::pin(fut);
    for _ in 0..500_000 {
        if let Poll::Ready(out) = pinned.as_mut().poll(&mut cx) {
            return out;
        }
    }
    panic!("deterministic LocalNode future did not resolve");
}

async fn boot_test_node(
    store: Arc<InMemoryRawStore>,
    key_port: Arc<InMemoryKey>,
    env: Arc<DeterministicEnv>,
    hub: &InMemoryNetHub,
    endpoint_seed: [u8; 32],
    user: &UserIdentity,
    device_seed: [u8; 32],
) -> (Arc<LocalNode>, DeviceIdentity) {
    let net = hub.register_endpoint(EndpointId::from_bytes(endpoint_seed));
    let node = LocalNode::open_store(
        net,
        store as Arc<dyn RawStorePort>,
        key_port as Arc<dyn KeyPort>,
        env as Arc<dyn EnvPort>,
    )
    .await
    .expect("open store");
    let dev = node
        .initialize_identity(user, device_seed)
        .await
        .expect("init identity");
    (node, dev)
}

async fn setup_root_domain(
    node: &LocalNode,
    dev: &DeviceIdentity,
    domain: AccessDomainId,
    phase_seed: u8,
) -> (node_substrate::DomainControlId, PhaseSecret) {
    let secret = PhaseSecret::from_bytes([phase_seed; 32]);
    let commit = derive_phase_secret_commit(domain, &secret);
    let genesis = DomainControlRecordV1::sign_with_seal_and_commit(
        domain,
        BoundedCanonicalSet::empty(),
        0,
        0,
        None,
        DomainControlOp::Genesis {
            spec: DomainGenesisV1 {
                domain,
                topology: DomainTopology::Root,
                founder: dev.user_id(),
            },
            initial_members: BTreeMap::new(),
        },
        None,
        Some(commit),
        dev,
    );
    let head = node
        .apply_domain_control(genesis)
        .await
        .expect("apply domain genesis");
    node.register_phase_secret(domain, head, secret.clone())
        .await
        .expect("register phase secret");
    (head, secret)
}

async fn write_blob_bytes(
    node: &LocalNode,
    domain: AccessDomainId,
    data: &[u8],
) -> (node_substrate::BlobRef, node_substrate::LeaseId) {
    let sid = node
        .begin_blob_write(domain, BlobCompressionPolicy::default())
        .expect("begin blob");
    node.write_blob_chunk(sid, data)
        .await
        .expect("write blob chunk");
    node.commit_blob_write(sid).await.expect("commit blob")
}

#[test]
fn persisted_physical_quota_survives_reboot_and_enforces_limit() {
    block_on(async {
        let hub = InMemoryNetHub::new();
        let store = Arc::new(InMemoryRawStore::new());
        let key_port = Arc::new(InMemoryKey::from_seed([0x41; 32]));
        let env = Arc::new(DeterministicEnv::new(1_000, 1_750_000_000_000));
        let user = UserIdentity::from_seed([0x11; 32]);

        let (node, dev) = boot_test_node(
            Arc::clone(&store),
            Arc::clone(&key_port),
            Arc::clone(&env),
            &hub,
            [0x01; 32],
            &user,
            [0x22; 32],
        )
        .await;
        let domain = AccessDomainId::from_bytes([0x33; 32]);
        let _ = setup_root_domain(&node, &dev, domain, 0x55).await;

        assert_eq!(node.physical_quota_bytes().expect("quota"), None);
        node.set_persisted_physical_quota_bytes(Some(1_024))
            .await
            .expect("persist quota");
        assert_eq!(node.physical_quota_bytes().expect("quota"), Some(1_024));

        // Cold reboot over the same store must restore persisted quota.
        drop(node);
        let rebooted = LocalNode::open_store(
            hub.register_endpoint(EndpointId::from_bytes([0x01; 32])),
            Arc::clone(&store) as Arc<dyn RawStorePort>,
            Arc::clone(&key_port) as Arc<dyn KeyPort>,
            Arc::clone(&env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("reboot node");
        assert_eq!(rebooted.physical_quota_bytes().expect("quota"), Some(1_024));

        // Exceeding the persisted quota must fail with QuotaExceeded (use incompressible bytes).
        let sid = rebooted
            .begin_blob_write(domain, BlobCompressionPolicy::default())
            .expect("begin blob");
        let mut big = vec![0u8; 4_096];
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for byte in &mut big {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            *byte = (x & 0xFF) as u8;
        }
        let write_res = rebooted.write_blob_chunk(sid, &big).await;
        let err = match write_res {
            Err(e) => e,
            Ok(()) => rebooted
                .commit_blob_write(sid)
                .await
                .expect_err("expected QuotaExceeded"),
        };
        assert!(
            matches!(err, NodeError::QuotaExceeded),
            "expected QuotaExceeded, got {err:?}"
        );

        // Clearing the persisted quota must survive reboot and allow writing again.
        rebooted
            .set_persisted_physical_quota_bytes(None)
            .await
            .expect("clear quota");
        drop(rebooted);
        let rebooted2 = LocalNode::open_store(
            hub.register_endpoint(EndpointId::from_bytes([0x01; 32])),
            Arc::clone(&store) as Arc<dyn RawStorePort>,
            Arc::clone(&key_port) as Arc<dyn KeyPort>,
            Arc::clone(&env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("reboot after clear");
        assert_eq!(rebooted2.physical_quota_bytes().expect("quota"), None);
        let (blob, lease) = write_blob_bytes(&rebooted2, domain, &vec![0xCDu8; 4_096]).await;
        rebooted2.release_object_lease(lease).expect("release");
        assert_eq!(blob.total_logical_length(), 4_096);
    });
}

#[test]
fn corrupt_persisted_quota_fails_closed_on_boot() {
    block_on(async {
        let hub = InMemoryNetHub::new();
        let store = Arc::new(InMemoryRawStore::new());
        let key_port = Arc::new(InMemoryKey::from_seed([0x42; 32]));
        let env = Arc::new(DeterministicEnv::new(1_000, 1_750_000_000_000));
        let user = UserIdentity::from_seed([0x12; 32]);

        let (node, _dev) = boot_test_node(
            Arc::clone(&store),
            Arc::clone(&key_port),
            Arc::clone(&env),
            &hub,
            [0x02; 32],
            &user,
            [0x23; 32],
        )
        .await;
        drop(node);

        store
            .commit_batch(vec![KvWriteOp::Put {
                ns: KvNamespace::Kernel(0),
                key: b"physical_quota_bytes_v1".to_vec(),
                value: Bytes::from_static(b"bad"),
            }])
            .await
            .expect("inject corrupt quota");
        store.flush_durable().await.expect("flush");

        let err = match LocalNode::open_store(
            hub.register_endpoint(EndpointId::from_bytes([0x02; 32])),
            Arc::clone(&store) as Arc<dyn RawStorePort>,
            Arc::clone(&key_port) as Arc<dyn KeyPort>,
            Arc::clone(&env) as Arc<dyn EnvPort>,
        )
        .await
        {
            Ok(_) => panic!("expected boot failure on corrupt quota"),
            Err(e) => e,
        };
        assert!(
            matches!(
                err,
                NodeError::Hal(HalError::Corrupt(_))
                    | NodeError::Kernel(node_substrate::KernelError::Decode(_))
            ),
            "expected fail-closed decode/corrupt error, got {err:?}"
        );
    });
}

#[test]
fn storage_accounting_and_reclaim_preserve_live_and_pinned_chunks() {
    block_on(async {
        let hub = InMemoryNetHub::new();
        let store = Arc::new(InMemoryRawStore::new());
        let key_port = Arc::new(InMemoryKey::from_seed([0x43; 32]));
        let env = Arc::new(DeterministicEnv::new(1_000, 1_750_000_000_000));
        let user = UserIdentity::from_seed([0x13; 32]);

        let (node, dev) = boot_test_node(
            Arc::clone(&store),
            Arc::clone(&key_port),
            Arc::clone(&env),
            &hub,
            [0x03; 32],
            &user,
            [0x24; 32],
        )
        .await;
        let domain = AccessDomainId::from_bytes([0x34; 32]);
        let (phase, secret) = setup_root_domain(&node, &dev, domain, 0x66).await;

        // Create an object referencing blob_v1.
        let (blob_v1, lease_v1) = write_blob_bytes(&node, domain, &vec![0x11u8; 80_000]).await;
        let payload_v1 = RecordPayloadV1::External(blob_v1.clone());
        let spec = ObjectGenesisV1 {
            type_id: TypeId::new("core.file@1").expect("type"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dag"),
            flags: ObjectFlags::NONE,
            creator_user: user.user_id(),
            creation_nonce: [0x77; 32],
            initial_content_root: Some(payload_v1.content_root()),
        };
        let object_id = spec.derive_object_id(domain);
        let refs_v1 = BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(vec![
            RetentionRef::Blob(blob_v1.clone()),
        ])
        .expect("ret");
        let pt_v1 = RecordPlaintextV1::genesis(StorageEpoch(1), spec, Some(payload_v1), refs_v1)
            .expect("pt_v1");
        let rec_v1 = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain,
                object: object_id,
                author: dev.device_ref(),
                policy_phase: phase,
                parents: BoundedCanonicalSet::empty(),
            },
            &pt_v1,
            &secret,
            ObjectNonce::from_bytes([0xA1; 24]),
            &dev,
        )
        .expect("seal v1");
        let _ = node
            .admit_record_batch(vec![rec_v1.clone()], AdmissionOrigin::Local, vec![])
            .await
            .expect("admit v1");
        node.release_object_lease(lease_v1).expect("release v1");

        // Overwrite object with blob_v2 so blob_v1 becomes unreferenced (reclaimable).
        let (blob_v2, lease_v2) = write_blob_bytes(&node, domain, &vec![0x22u8; 90_000]).await;
        let refs_v2 = BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(vec![
            RetentionRef::Blob(blob_v2.clone()),
        ])
        .expect("ret");
        let pt_v2 = RecordPlaintextV1::append(
            StorageEpoch(1),
            None,
            RecordPayloadV1::External(blob_v2.clone()),
            refs_v2,
        )
        .expect("pt_v2");
        let rec_v2 = SignedRecordV1::seal_and_sign(
            RecordContextV1 {
                domain,
                object: object_id,
                author: dev.device_ref(),
                policy_phase: phase,
                parents: BoundedCanonicalSet::singleton(rec_v1.record_id()).expect("parents"),
            },
            &pt_v2,
            &secret,
            ObjectNonce::from_bytes([0xA2; 24]),
            &dev,
        )
        .expect("seal v2");
        let _ = node
            .admit_record_batch(vec![rec_v2], AdmissionOrigin::Local, vec![])
            .await
            .expect("admit v2");
        node.release_object_lease(lease_v2).expect("release v2");

        // Write a third blob and protect it via an active RetentionPin (must NOT be reclaimed).
        let (blob_pinned, lease_pinned) =
            write_blob_bytes(&node, domain, &vec![0x33u8; 70_000]).await;
        let pinned_chunks: BTreeSet<_> = blob_pinned.chunk_ids().into_iter().collect();
        let _receipt = node
            .pin_retention(
                RetentionPinRequest {
                    pin_id: RecordId::from_bytes([0x99; 32]),
                    protected_chunks: pinned_chunks,
                    ttl_ms: NonZeroU64::new(60_000).expect("nz"),
                },
                vec![],
            )
            .await
            .expect("pin retention");
        node.release_object_lease(lease_pinned)
            .expect("release pinned");

        let acct = node
            .inspect_storage_accounting(10_000)
            .await
            .expect("inspect accounting");
        assert!(!acct.truncated);
        assert!(!acct.pending_deps_blocking_gc);
        assert!(acct.live_blob_bytes > 0);
        assert!(acct.protected_other_blob_bytes > 0);
        assert!(acct.reclaimable_blob_bytes > 0);
        assert!(acct.reclaimable_chunk_count > 0);
        // Conservation law: total == live + history + other_protected + reclaimable.
        assert_eq!(
            acct.total_physical_blob_bytes,
            acct.live_blob_bytes
                + acct.history_blob_bytes
                + acct.protected_other_blob_bytes
                + acct.reclaimable_blob_bytes
        );

        let dom_entry = acct
            .domains
            .iter()
            .find(|d| d.domain == domain)
            .expect("domain entry");
        assert_eq!(dom_entry.live_blob_bytes, acct.live_blob_bytes);

        let report = node.reclaim_storage(64, 64).await.expect("reclaim storage");
        assert!(!report.aborted_pending_deps);
        assert_eq!(report.freed_bytes, acct.reclaimable_blob_bytes);
        assert_eq!(report.freed_chunks, acct.reclaimable_chunk_count);
        assert_eq!(
            report.remaining_physical_bytes,
            acct.live_blob_bytes + acct.protected_other_blob_bytes
        );

        // Live blob_v2 and pinned blob_pinned remain intact and readable.
        let v2_read = node
            .read_blob_range(&blob_v2, 0, 128)
            .await
            .expect("read live blob_v2");
        assert_eq!(v2_read, vec![0x22u8; 128]);
        let pinned_read = node
            .read_blob_range(&blob_pinned, 0, 128)
            .await
            .expect("read pinned blob");
        assert_eq!(pinned_read, vec![0x33u8; 128]);

        // Subsequent inspection reports zero reclaimable bytes.
        let after = node
            .inspect_storage_accounting(10_000)
            .await
            .expect("inspect after reclaim");
        assert_eq!(after.reclaimable_blob_bytes, 0);
        assert_eq!(after.reclaimable_chunk_count, 0);
        assert_eq!(
            after.total_physical_blob_bytes,
            report.remaining_physical_bytes
        );
    });
}
