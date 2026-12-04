#![cfg(all(test, not(target_arch = "wasm32")))]

use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::sync::Arc;
use std::time::Duration;

use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, BaseWritePolicy, BoundedCanonicalSet, DagPolicy, DeviceIdentity, EndpointId,
    GrantableRole, InlinePayload, LocalNode, ObjectFlags, ObjectGenesisV1, RecordPayloadV1, TypeId,
    UserControlOp, UserControlRecordV1, UserIdentity, WritePolicy,
};

use super::{DropEnvelopeV1, derive_domain_drop_bucket};
use crate::engine::FabricNode;
use crate::facade::{AppendRecordRequest, DomainGenesisSpec, FabricDataPlane, FabricEvent};
use crate::wire::PeerCaps;

/// Regression test for `drop_recv_gate` reentrant self-deadlock on live `seq > expected_seq`
/// gap recovery: receiving `seq = 2` (out-of-order `rec2` depending on missing `rec1`) when
/// `last_seq = 0` with a mapped domain & online peer MUST NOT deadlock, MUST emit
/// `DropGapDetected`, and MUST recover `rec1` via fallback `Sync` + drain `rec2`.
#[tokio::test]
async fn live_seq_gap_recovery_does_not_deadlock_on_drop_recv_gate() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(901, 1_700_000_000_000));

    let alice_user = UserIdentity::from_seed([1; 32]);
    let alice_dev = DeviceIdentity::from_seed(alice_user.user_id(), [11; 32]);
    let alice_ep = EndpointId::from_bytes([1; 32]);
    let alice_local = LocalNode::boot_from_store(
        alice_dev.clone(),
        hub.register_endpoint(alice_ep),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([101; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("alice local");

    let bob_user = UserIdentity::from_seed([2; 32]);
    let bob_dev = DeviceIdentity::from_seed(bob_user.user_id(), [22; 32]);
    let bob_ep = EndpointId::from_bytes([2; 32]);
    let bob_local = LocalNode::boot_from_store(
        bob_dev.clone(),
        hub.register_endpoint(bob_ep),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([102; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("bob local");

    let alice_uc = UserControlRecordV1::sign_genesis(
        &alice_user,
        UserControlOp::AuthorizeDevice {
            device: alice_dev.device_id(),
            hpke_pubkey: alice_dev.hpke_public_key(),
        },
    );
    let bob_uc = UserControlRecordV1::sign_genesis(
        &bob_user,
        UserControlOp::AuthorizeDevice {
            device: bob_dev.device_id(),
            hpke_pubkey: bob_dev.hpke_public_key(),
        },
    );
    for local in [&alice_local, &bob_local] {
        local.apply_user_control(alice_uc.clone()).await.expect("a");
        local.apply_user_control(bob_uc.clone()).await.expect("b");
    }

    let caps = PeerCaps::default();
    let alice_fab = FabricNode::boot(Arc::clone(&alice_local), caps)
        .await
        .expect("alice fab");
    let bob_fab = FabricNode::boot(Arc::clone(&bob_local), caps)
        .await
        .expect("bob fab");
    let alice_tasks = alice_fab.spawn_handlers();
    let bob_tasks = bob_fab.spawn_handlers();

    let domain = AccessDomainId::from_bytes([0x99; 32]);
    alice_fab
        .create_domain(DomainGenesisSpec {
            domain,
            parent_domain: None,
            initial_members: BTreeMap::from([(bob_user.user_id(), GrantableRole::Editor)]),
        })
        .await
        .expect("create domain");
    let dom = alice_local.domain_state(domain).expect("s").expect("e");
    for dc in dom.control_records_topo() {
        bob_local
            .apply_domain_control(dc.clone())
            .await
            .expect("dc");
        let cid = dc.control_id();
        if let Some(sec) = alice_local.domain_phase_secret(domain, cid).expect("sec") {
            bob_local
                .register_phase_secret(domain, cid, sec)
                .await
                .expect("reg");
        }
    }

    // Partition temporarily while Alice writes rec1 -> rec2 so Gossip does not deliver them.
    hub.set_partition(alice_ep, bob_ep, true);
    let p1 = RecordPayloadV1::Inline(InlinePayload::new(b"gap-rec1".to_vec()).expect("p1"));
    let (obj_id, rec1_id) = alice_fab
        .create_object(
            domain,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.file@1").expect("tid"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(16).expect("cap"),
                flags: ObjectFlags::NONE,
                creator_user: alice_user.user_id(),
                creation_nonce: [42; 32],
                initial_content_root: Some(p1.content_root()),
            },
            Some(p1),
            BoundedCanonicalSet::default(),
        )
        .await
        .expect("rec1");
    let rec2_id = alice_fab
        .append_record(AppendRecordRequest {
            domain,
            object: obj_id,
            parents: BoundedCanonicalSet::singleton(rec1_id).expect("singleton"),
            subkey: None,
            payload: RecordPayloadV1::Inline(InlinePayload::new(b"gap-rec2".to_vec()).expect("p2")),
            retained_refs: BoundedCanonicalSet::default(),
        })
        .await
        .expect("rec2");
    let rec2 = alice_local
        .get_record_async(domain, rec2_id)
        .await
        .expect("r2")
        .expect("ex")
        .0;

    // Reconnect Alice <-> Bob and map bucket -> domain on Bob; simulate live seq=2 gap!
    hub.set_partition(alice_ep, bob_ep, false);
    let dom_secret = alice_local
        .domain_phase_secret(domain, dom.head())
        .expect("sec")
        .expect("some");
    let bucket = derive_domain_drop_bucket(domain, &dom_secret);
    let custodian = EndpointId::from_bytes([0xCC; 32]);
    bob_fab.add_peer(alice_ep);
    bob_fab.register_drop_bucket_domain(bucket, domain);

    let mut events = bob_fab.watch();
    let res = Box::pin(tokio::time::timeout(
        Duration::from_secs(5),
        bob_fab.handle_inbound_drop_item_counted(
            custodian,
            NonZeroU64::MIN,
            bucket,
            NonZeroU64::new(2).expect("nz"), // seq=2 > expected_seq=1 triggers live gap fallback Sync!
            DropEnvelopeV1::DomainRecord(rec2),
            true,
        ),
    ))
    .await
    .expect("MUST NOT deadlock on drop_recv_gate during live seq gap fallback Sync");
    let _ = res.expect("handle_inbound_drop_item_counted succeeds");

    let mut saw_gap = false;
    while let Ok(ev) = events.try_recv() {
        if matches!(
            ev,
            FabricEvent::DropGapDetected {
                expected_seq,
                observed_seq: 2,
                ..
            } if expected_seq.get() == 1
        ) {
            saw_gap = true;
        }
    }
    assert!(saw_gap, "Must emit DropGapDetected on live seq=2 gap");
    assert!(
        bob_local
            .get_record_async(domain, rec1_id)
            .await
            .expect("r1")
            .is_some(),
        "Fallback Sync must pull missing rec1"
    );
    assert!(
        bob_local
            .get_record_async(domain, rec2_id)
            .await
            .expect("r2")
            .is_some(),
        "Staged rec2 must automatically drain and admit after fallback Sync pulls rec1"
    );
    assert!(bob_fab.pending_drop_dependencies().is_empty());

    for h in alice_tasks.into_iter().chain(bob_tasks) {
        h.abort();
    }
}

#[test]
fn push_to_subscribers_evicts_lagged_subscriber_across_all_subscribed_buckets() {
    use std::collections::BTreeMap;
    use std::num::NonZeroU64;
    use tokio::sync::mpsc;

    use crate::drop::custodian::CustodianState;
    use crate::drop::{
        BlindCipherEnvelopeV1, BlindMailboxKeys, BlindPayloadV1, DropBucketId, DropSubDeliveryMode,
    };
    use node_substrate::RecordId;

    let mut custodian = CustodianState::default();
    let mb = BlindMailboxKeys::from_seeds([0x11; 32], [0x22; 32], [0x33; 32]);
    let b1 = mb.mailbox_id;
    let b2 = DropBucketId::from_bytes([0x22; 32]);
    let b3 = DropBucketId::from_bytes([0x33; 32]);
    let buckets: BTreeMap<DropBucketId, DropSubDeliveryMode> = [
        (b1, DropSubDeliveryMode::Full),
        (b2, DropSubDeliveryMode::Full),
        (b3, DropSubDeliveryMode::NotifyOnly),
    ]
    .into_iter()
    .collect();
    let env = BlindCipherEnvelopeV1::seal(&mb, &BlindPayloadV1::NotifyHint(vec![0xAA; 16]), 1)
        .expect("seal test envelope");

    let (tx, _rx) = mpsc::channel(1);
    let _sub_id = custodian.register_subscriber(&buckets, tx);
    assert_eq!(custodian.subscribers.len(), 3);

    // Fill the 1-slot channel on `b1`, then push one more frame to trigger `Full`.
    custodian.push_to_subscribers(
        b1,
        NonZeroU64::new(1).expect("nz"),
        RecordId::from_bytes([0x41; 32]),
        64,
        &env,
    );
    assert_eq!(custodian.subscribers.len(), 3);
    custodian.push_to_subscribers(
        b1,
        NonZeroU64::new(2).expect("nz"),
        RecordId::from_bytes([0x42; 32]),
        64,
        &env,
    );

    // Lagged subscriber MUST be unregistered across ALL subscribed buckets (`b1`, `b2`, `b3`).
    assert!(
        custodian.subscribers.is_empty(),
        "lagged subscriber must be pruned from all buckets, remaining: {:?}",
        custodian.subscribers.keys().collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn sync_obligation_quorum_requires_r_distinct_peers_and_deletes_satisfied_row() {
    use std::num::{NonZeroU8, NonZeroU32};
    use std::sync::Arc;

    use node_substrate::hal::{EnvPort, KeyPort, RawStorePort};
    use node_substrate::mem_hal::{
        DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore,
    };
    use node_substrate::{
        AccessDomainId, BaseWritePolicy, BoundedCanonicalSet, DagPolicy, DeviceIdentity,
        DomainControlRecordV1, DomainGenesisV1, DomainTopology, EndpointId, GrantableRole,
        InlinePayload, LocalNode, ObjectFlags, ObjectGenesisV1, PhaseSecret, RecordPayloadV1,
        TypeId, UserControlOp, UserControlRecordV1, UserIdentity, WritePolicy,
        derive_phase_secret_commit,
    };

    use crate::engine::{FabricBucket, FabricNode};
    use crate::facade::FabricDataPlane;
    use crate::wire::{PeerCaps, ProtocolFlags, StorageClass};

    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(0x55, 1_700_000_000_000));

    let make_peer = |u_seed: [u8; 32], d_seed: [u8; 32], ep_seed: [u8; 32], k_seed: [u8; 32]| {
        let hub = hub.clone();
        let env = Arc::clone(&env);
        async move {
            let user = UserIdentity::from_seed(u_seed);
            let dev = DeviceIdentity::from_seed(user.user_id(), d_seed);
            let ep = EndpointId::from_bytes(ep_seed);
            let store = Arc::new(InMemoryRawStore::new());
            let node = LocalNode::boot_from_store(
                dev.clone(),
                hub.register_endpoint(ep),
                Arc::clone(&store) as Arc<dyn RawStorePort>,
                Arc::new(InMemoryKey::from_seed(k_seed)) as Arc<dyn KeyPort>,
                Arc::clone(&env) as Arc<dyn EnvPort>,
            )
            .await
            .expect("boot");
            let uc = UserControlRecordV1::sign_genesis(
                &user,
                UserControlOp::AuthorizeDevice {
                    device: dev.device_id(),
                    hpke_pubkey: dev.hpke_public_key(),
                },
            );
            node.apply_user_control(uc).await.expect("uc");
            let fab = FabricNode::boot(
                Arc::clone(&node),
                PeerCaps::new(
                    StorageClass::Durable,
                    NonZeroU32::new(256 * 1024).expect("nz"),
                    ProtocolFlags::V1,
                ),
            )
            .await
            .expect("fab");
            let tasks = fab.spawn_handlers();
            (user, dev, ep, store, node, fab, tasks)
        }
    };

    let (alice_u, alice_d, _alice_ep, _a_store, alice_node, alice_fab, alice_tasks) =
        make_peer([1; 32], [11; 32], [21; 32], [31; 32]).await;
    let (bob_u, _bob_d, bob_ep, _b_store, bob_node, _bob_fab, bob_tasks) =
        make_peer([2; 32], [12; 32], [22; 32], [32; 32]).await;
    let (carol_u, _carol_d, carol_ep, _c_store, carol_node, _carol_fab, carol_tasks) =
        make_peer([3; 32], [13; 32], [23; 32], [33; 32]).await;

    for (u, src) in [
        (alice_u.user_id(), &alice_node),
        (bob_u.user_id(), &bob_node),
        (carol_u.user_id(), &carol_node),
    ] {
        for uc in src.user_control_records(u).expect("ucs") {
            for dst in [&alice_node, &bob_node, &carol_node] {
                dst.apply_user_control(uc.clone()).await.expect("apply uc");
            }
        }
    }

    let dom = AccessDomainId::from_bytes([0x66; 32]);
    let sec = PhaseSecret::from_bytes([0x67; 32]);
    let gen_dc = DomainControlRecordV1::sign_genesis(
        DomainGenesisV1 {
            domain: dom,
            topology: DomainTopology::Root,
            founder: alice_u.user_id(),
        },
        std::collections::BTreeMap::from([
            (bob_u.user_id(), GrantableRole::Editor),
            (carol_u.user_id(), GrantableRole::Editor),
        ]),
        derive_phase_secret_commit(dom, &sec),
        None,
        &alice_d,
    );
    let head = gen_dc.control_id();
    for dst in [&alice_node, &bob_node, &carol_node] {
        let _ = dst.apply_domain_control(gen_dc.clone()).await.expect("dc");
        dst.register_phase_secret(dom, head, sec.clone())
            .await
            .expect("sec");
    }

    // Require R = 2 distinct durable peers before an obligation clears!
    alice_fab.set_required_sync_replicas(NonZeroU8::new(2).expect("nz2"));
    let payload = RecordPayloadV1::Inline(InlinePayload::from_slice(b"quorum-two").expect("in"));
    let (_, rid) = alice_fab
        .create_object(
            dom,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.note@1").expect("t"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(8).expect("dag"),
                flags: ObjectFlags::NONE,
                creator_user: alice_u.user_id(),
                creation_nonce: [0x68; 32],
                initial_content_root: Some(payload.content_root()),
            },
            Some(payload),
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("create");

    // Syncing ONLY with Bob (1 replica) must leave obligation pending!
    alice_fab
        .sync_with_peer(bob_ep, dom)
        .await
        .expect("sync bob");
    let prog_after_1 = alice_fab.sync_progress(dom).await.expect("prog1");
    assert_eq!(prog_after_1.meta.completed, 0);
    assert_eq!(prog_after_1.meta.remaining, 1);
    assert!(
        alice_node
            .fabric_kv()
            .get(FabricBucket::Obligations as u8, rid.as_bytes())
            .await
            .expect("kv get")
            .is_some(),
        "obligation row must stay persisted after only 1/2 replicas acked"
    );

    // Syncing with Bob AGAIN must NOT double-count Bob!
    alice_fab
        .sync_with_peer(bob_ep, dom)
        .await
        .expect("sync bob 2");
    let prog_after_1_dup = alice_fab.sync_progress(dom).await.expect("prog1 dup");
    assert_eq!(prog_after_1_dup.meta.completed, 0);
    assert_eq!(prog_after_1_dup.meta.remaining, 1);

    // Syncing with Carol (2nd distinct peer) satisfies quorum R=2, DELETES the durable KV row,
    // and updates O(1) `sync_progress` cleanly!
    alice_fab
        .sync_with_peer(carol_ep, dom)
        .await
        .expect("sync carol");
    let prog_after_2 = alice_fab.sync_progress(dom).await.expect("prog2");
    assert_eq!(prog_after_2.meta.completed, 1);
    assert_eq!(prog_after_2.meta.remaining, 0);
    assert!(
        alice_node
            .fabric_kv()
            .get(FabricBucket::Obligations as u8, rid.as_bytes())
            .await
            .expect("kv get 2")
            .is_none(),
        "satisfied obligation row MUST be deleted from FabricBucket::Obligations"
    );

    for t in alice_tasks.into_iter().chain(bob_tasks).chain(carol_tasks) {
        t.abort();
    }
}
