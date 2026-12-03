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
    let res = tokio::time::timeout(
        Duration::from_secs(5),
        bob_fab.handle_inbound_drop_item(
            custodian,
            NonZeroU64::MIN,
            bucket,
            NonZeroU64::new(2).expect("nz"), // seq=2 > expected_seq=1 triggers live gap fallback Sync!
            DropEnvelopeV1::DomainRecord(rec2),
        ),
    )
    .await
    .expect("MUST NOT deadlock on drop_recv_gate during live seq gap fallback Sync");
    res.expect("handle_inbound_drop_item succeeds");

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
