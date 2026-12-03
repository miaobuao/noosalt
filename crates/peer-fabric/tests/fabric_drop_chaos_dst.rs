//! Deterministic Chaos Simulation Testing (DST) across `replica-kernel`, `node-substrate`, and `peer-fabric`:
//! - `peer-fabric/src/drop.rs` (Drop Custodian quotas, renewals, TTL expiry, monotonic clock
//!   isolation from hostile wall-clock jumps, cold crash-reboots, cursor gap detection & recovery);
//! - `peer-fabric/src/engine.rs` (multi-peer RBSR Sync, Gossip silent-drop resilience,
//!   network partition & heal, blob chunk fetch convergence, obligation reconciliation);
//! - `node-substrate/src/engine.rs` (WAL crash-reboot + conservative GC under concurrent Drop pins).
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::Arc;

use node_substrate::hal::{EnvPort, KeyPort, RawNetPort, RawStorePort};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, BaseWritePolicy, BlobCompressionPolicy, BoundedCanonicalSet, DagPolicy,
    DeviceIdentity, EndpointId, GrantableRole, InlinePayload, LocalNode, ObjectFlags,
    ObjectGenesisV1, RecordPayloadV1, TypeId, UserControlOp, UserControlRecordV1, UserIdentity,
    WritePolicy,
};
use peer_fabric::{
    AppendRecordRequest, DomainGenesisSpec, DropEnvelopeV1, DropPutDecision, DropQuotaPolicy,
    DropTtlMs, FabricDataPlane, FabricEvent, FabricNode, PeerCaps, ProtocolFlags, StorageClass,
    derive_domain_blind_mailbox,
};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            let b = u64::try_from(bound).expect("bound fits u64");
            usize::try_from(self.next_u64() % b).expect("rem fits usize")
        }
    }
}

struct NodeRig {
    user: UserIdentity,
    dev: DeviceIdentity,
    ep: EndpointId,
    key_seed: [u8; 32],
    caps: PeerCaps,
    store: InMemoryRawStore,
    local: Arc<LocalNode>,
    fab: Arc<FabricNode>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl NodeRig {
    async fn boot_fresh(
        hub: &InMemoryNetHub,
        env: &Arc<DeterministicEnv>,
        user_seed: [u8; 32],
        dev_seed: [u8; 32],
        ep_seed: [u8; 32],
        key_seed: [u8; 32],
        storage_class: StorageClass,
    ) -> Self {
        let user = UserIdentity::from_seed(user_seed);
        let dev = DeviceIdentity::from_seed(user.user_id(), dev_seed);
        let ep = EndpointId::from_bytes(ep_seed);
        let store = InMemoryRawStore::new();
        let caps = PeerCaps::new(
            storage_class,
            NonZeroU32::new(256 * 1024).expect("nz"),
            ProtocolFlags::V1,
        );
        let local = LocalNode::boot_from_store(
            dev.clone(),
            hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
            Arc::new(store.clone()) as Arc<dyn RawStorePort>,
            Arc::new(InMemoryKey::from_seed(key_seed)) as Arc<dyn KeyPort>,
            Arc::clone(env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("boot local");
        let uc = UserControlRecordV1::sign_genesis(
            &user,
            UserControlOp::AuthorizeDevice {
                device: dev.device_id(),
                hpke_pubkey: dev.hpke_public_key(),
            },
        );
        local.apply_user_control(uc).await.expect("auth self");
        let fab = FabricNode::boot(Arc::clone(&local), caps)
            .await
            .expect("boot fab");
        let tasks = fab.spawn_handlers();
        Self {
            user,
            dev,
            ep,
            key_seed,
            caps,
            store,
            local,
            fab,
            tasks,
        }
    }

    async fn cold_crash_reboot(
        &mut self,
        hub: &InMemoryNetHub,
        env: &Arc<DeterministicEnv>,
        peers: &[EndpointId],
    ) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
        self.store = self.store.crash_and_recover();
        let local = LocalNode::boot_from_store(
            self.dev.clone(),
            hub.register_endpoint(self.ep) as Arc<dyn RawNetPort>,
            Arc::new(self.store.clone()) as Arc<dyn RawStorePort>,
            Arc::new(InMemoryKey::from_seed(self.key_seed)) as Arc<dyn KeyPort>,
            Arc::clone(env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("cold reboot local");
        let fab = FabricNode::boot(Arc::clone(&local), self.caps)
            .await
            .expect("cold reboot fab");
        for &p in peers {
            if p != self.ep {
                fab.add_peer(p);
            }
        }
        let tasks = fab.spawn_handlers();
        self.local = local;
        self.fab = fab;
        self.tasks = tasks;
    }

    fn shutdown(&mut self) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
    }
}

async fn exchange_user_controls(nodes: &[&NodeRig]) {
    for src in nodes {
        let ucs = src
            .local
            .user_control_records(src.user.user_id())
            .expect("ucs");
        for dst in nodes {
            if dst.ep == src.ep {
                continue;
            }
            for uc in &ucs {
                dst.local
                    .apply_user_control(uc.clone())
                    .await
                    .expect("share uc");
            }
            dst.fab.add_peer(src.ep);
        }
    }
}

/// Tests Drop Custodian quota accounting, renewal idempotence, monotonic-clock TTL expiry
/// under hostile wall-clock jumps, conservative GC interaction, and cold crash-reboots
/// across randomized seeds.
#[tokio::test]
async fn drop_custodian_quota_expiry_wall_clock_and_reboot_chaos_dst() {
    for seed in 0u64..8 {
        let mut rng = SplitMix64(0xD209_C4A0_0000_0000 ^ seed.wrapping_mul(0x9E37_79B9));
        let s = u8::try_from(seed).expect("s");
        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(5000 + seed, 1_700_000_000_000));

        let mut alice = NodeRig::boot_fresh(
            &hub,
            &env,
            [s + 1; 32],
            [s + 11; 32],
            [s + 101; 32],
            [s + 201; 32],
            StorageClass::Durable,
        )
        .await;
        let mut cust = NodeRig::boot_fresh(
            &hub,
            &env,
            [s + 2; 32],
            [s + 22; 32],
            [s + 102; 32],
            [s + 202; 32],
            StorageClass::AlwaysOn,
        )
        .await;
        let mut bob = NodeRig::boot_fresh(
            &hub,
            &env,
            [s + 3; 32],
            [s + 33; 32],
            [s + 103; 32],
            [s + 203; 32],
            StorageClass::Durable,
        )
        .await;

        let all_eps = [alice.ep, cust.ep, bob.ep];
        exchange_user_controls(&[&alice, &cust, &bob]).await;

        let dom = AccessDomainId::from_bytes([s.wrapping_add(0x40); 32]);
        alice
            .fab
            .create_domain(DomainGenesisSpec {
                domain: dom,
                parent_domain: None,
                initial_members: BTreeMap::from([
                    (cust.user.user_id(), GrantableRole::Editor),
                    (bob.user.user_id(), GrantableRole::Editor),
                ]),
            })
            .await
            .expect("create dom");
        cust.fab
            .sync_with_peer(alice.ep, dom)
            .await
            .expect("c sync");
        bob.fab.sync_with_peer(alice.ep, dom).await.expect("b sync");

        // Tight per-mailbox & total strict quota to trigger real `QuotaExceeded` + expiry recovery!
        let quota = DropQuotaPolicy::StrictExplicit {
            max_total_bytes: 2_800,
            max_per_mailbox_bytes: 2_400,
            max_envelope_bytes: 1_800,
            pow_difficulty_bits: 12,
        };
        cust.fab.configure_drop_quota(quota);

        let phase_head = alice
            .local
            .domain_state(dom)
            .expect("ds")
            .expect("some")
            .head();
        let phase_secret = alice
            .local
            .domain_phase_secret(dom, phase_head)
            .expect("sec")
            .expect("some");
        let keys = derive_domain_blind_mailbox(dom, &phase_secret);
        let bucket = keys.mailbox_id;
        bob.fab.register_drop_bucket_domain(bucket, dom);

        let spec = ObjectGenesisV1 {
            type_id: TypeId::new("core.log@1").expect("t"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::mergeable(8).expect("dag"),
            flags: ObjectFlags::NONE,
            creator_user: alice.user.user_id(),
            creation_nonce: [s.wrapping_add(0x77); 32],
            initial_content_root: None,
        };
        let (oid, mut last_rid) = alice
            .fab
            .create_object(dom, spec, None, BoundedCanonicalSet::empty())
            .await
            .expect("create obj");

        let mut last_seen_seq = 0u64;
        let mut accepted_envelopes: Vec<DropEnvelopeV1> = Vec::new();

        for step in 0u64..25 {
            match rng.next_usize(6) {
                // 0..=1: Alice appends a record & puts it to Custodian with short or long TTL
                0 | 1 => {
                    let payload_bytes =
                        format!("seed-{seed}-step-{step}-drop-payload").into_bytes();
                    let rid = alice
                        .fab
                        .append_record(AppendRecordRequest {
                            domain: dom,
                            object: oid,
                            parents: BoundedCanonicalSet::singleton(last_rid).expect("p"),
                            subkey: None,
                            payload: RecordPayloadV1::Inline(
                                InlinePayload::from_slice(&payload_bytes).expect("in"),
                            ),
                            retained_refs: BoundedCanonicalSet::empty(),
                        })
                        .await
                        .expect("append");
                    last_rid = rid;
                    let signed = alice
                        .local
                        .domain_records_async(dom)
                        .await
                        .expect("recs")
                        .into_iter()
                        .find(|r| r.record_id() == rid)
                        .expect("find rec");
                    let env_msg = DropEnvelopeV1::DomainRecord(signed);
                    let ttl_ms = if rng.next_usize(2) == 0 {
                        DropTtlMs::new(10_000).expect("10s")
                    } else {
                        DropTtlMs::new(60_000).expect("60s")
                    };
                    let active_before = cust.fab.custodian_active_bytes().expect("ab");
                    let decision = alice
                        .fab
                        .drop_put(cust.ep, &keys, env_msg.clone(), ttl_ms)
                        .await
                        .expect("drop put");
                    match decision {
                        DropPutDecision::Accepted { seq, .. } => {
                            assert!(
                                seq.get() > last_seen_seq,
                                "custodian DropPut seq MUST strictly increase across reboots (seed={seed}, step={step}, got={}, prev={last_seen_seq})",
                                seq.get()
                            );
                            last_seen_seq = seq.get();
                            let active_after = cust.fab.custodian_active_bytes().expect("aa");
                            assert!(
                                active_after <= 2_800,
                                "custodian active_bytes exceeded quota {active_after} > 2800 (seed={seed})"
                            );
                            assert!(active_after >= active_before);
                            accepted_envelopes.push(env_msg);
                        }
                        DropPutDecision::QuotaExceeded => {
                            // Legal when tight quota is full!
                        }
                        other => panic!("unexpected DropPut decision: {other:?}"),
                    }
                }

                // 2: Duplicate / TTL-renewal DropPut of an existing envelope: MUST NOT double-count bytes or allocate new seq!
                2 if !accepted_envelopes.is_empty() => {
                    let idx = rng.next_usize(accepted_envelopes.len());
                    let dup = accepted_envelopes[idx].clone();
                    let active_before = cust.fab.custodian_active_bytes().expect("ab");
                    let count_before = cust.fab.custodian_stored_count(bucket);
                    let res = alice
                        .fab
                        .drop_put(cust.ep, &keys, dup, DropTtlMs::new(45_000).expect("45s"))
                        .await
                        .expect("dup put");
                    if let DropPutDecision::Accepted { seq, .. } = res {
                        let active_after = cust.fab.custodian_active_bytes().expect("aa");
                        if seq.get() <= last_seen_seq {
                            // True renewal of still-stored item: active_bytes and stored_count MUST NOT grow!
                            assert_eq!(
                                active_after, active_before,
                                "DropPut renewal double-counted active_bytes (seed={seed}, step={step})"
                            );
                            assert_eq!(
                                cust.fab.custodian_stored_count(bucket),
                                count_before,
                                "DropPut renewal duplicated stored item (seed={seed}, step={step})"
                            );
                        } else {
                            // Item had expired & been swept, so re-upload allocated a fresh seq > last_seen_seq.
                            last_seen_seq = seq.get();
                        }
                    }
                }

                // 3: Hostile wall-clock jump (+/- 10 years!) MUST NOT expire ANY active Drop pin!
                3 => {
                    let active_before = cust.fab.custodian_active_bytes().expect("ab");
                    let jump_ms = if rng.next_usize(2) == 0 {
                        1_700_000_000_000u64.saturating_add(315_360_000_000) // +10 years
                    } else {
                        100_000 // jump way backwards
                    };
                    env.jump_wall_clock_ms(jump_ms);
                    let swept = cust.fab.sweep_expired_drop_items().await.expect("sweep");
                    assert_eq!(
                        swept, 0,
                        "hostile wall-clock jump MUST NOT expire monotonic Drop pins (seed={seed}, step={step})"
                    );
                    assert_eq!(
                        cust.fab.custodian_active_bytes().expect("aa"),
                        active_before
                    );
                }

                // 4: Advance real monotonic clock + sweep expired Drop items + conservative GC!
                4 => {
                    env.advance_ms(12_000);
                    let _ = cust.fab.sweep_expired_drop_items().await.expect("sweep");
                    let _ = cust.fab.step_conservative_gc(64).await.expect("cust gc");
                }

                // 5: Sudden power-loss cold crash-reboot of Custodian!
                _ => {
                    let active_before = cust.fab.custodian_active_bytes().expect("ab before");
                    let count_before = cust.fab.custodian_stored_count(bucket);
                    cust.cold_crash_reboot(&hub, &env, &all_eps).await;
                    cust.fab.configure_drop_quota(quota);
                    // Custodian reboot MUST preserve exact active_bytes and stored_count!
                    assert_eq!(
                        cust.fab.custodian_active_bytes().expect("ab after"),
                        active_before,
                        "custodian active_bytes drifted across cold reboot (seed={seed}, step={step})"
                    );
                    assert_eq!(
                        cust.fab.custodian_stored_count(bucket),
                        count_before,
                        "custodian stored_count drifted across cold reboot (seed={seed}, step={step})"
                    );
                }
            }
        }

        // Finally: advance past max TTL (65s), sweep all expired items, run GC, and verify
        // custodian_active_bytes returns cleanly to 0 (ZERO pin or quota leak!).
        env.advance_ms(65_000);
        let _ = cust
            .fab
            .sweep_expired_drop_items()
            .await
            .expect("final sweep");
        assert_eq!(
            cust.fab.custodian_active_bytes().expect("zero active"),
            0,
            "custodian leaked active_bytes after all TTLs expired (seed={seed})"
        );
        assert_eq!(
            cust.fab.custodian_stored_count(bucket),
            0,
            "custodian leaked stored_items after all TTLs expired (seed={seed})"
        );

        alice.shutdown();
        cust.shutdown();
        bob.shutdown();
    }
}

/// Chaos DST for Drop cursor gap + network partition + multi-peer convergence (Alice, Bob, Custodian):
/// Exercises:
/// 1. Bob subscribes to Custodian, receives initial item (anchoring cursor), then disconnects.
/// 2. Alice publishes multiple records + blobs while Bob is offline/partitioned; Custodian drops
///    older items via TTL expiry OR undergoes a cold crash-reboot (`custodian_boot_epoch` bumps).
/// 3. Bob reconnects `subscribe_drop` WHILE STILL PARTITIONED FROM ALICE -> detects Drop gap!
/// 4. Partition heals -> Bob syncs & reconciles -> Bob MUST converge bit-for-bit with Alice
///    on ALL records, tips, and readable blob bytes (ZERO silent sync holes!).
#[tokio::test]
async fn fabric_drop_gap_partition_reboot_and_blob_convergence_chaos_dst() {
    for seed in 0u64..8 {
        let mut rng = SplitMix64(0xFA82_1C05_0000_0000 ^ seed.wrapping_mul(0x9E37_79B9));
        let s = u8::try_from(seed).expect("s");
        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(6000 + seed, 1_700_000_000_000));

        let mut alice = NodeRig::boot_fresh(
            &hub,
            &env,
            [s + 41; 32],
            [s + 51; 32],
            [s + 141; 32],
            [s + 241; 32],
            StorageClass::Durable,
        )
        .await;
        let mut cust = NodeRig::boot_fresh(
            &hub,
            &env,
            [s + 42; 32],
            [s + 52; 32],
            [s + 142; 32],
            [s + 242; 32],
            StorageClass::AlwaysOn,
        )
        .await;
        let mut bob = NodeRig::boot_fresh(
            &hub,
            &env,
            [s + 43; 32],
            [s + 53; 32],
            [s + 143; 32],
            [s + 243; 32],
            StorageClass::Durable,
        )
        .await;

        let all_eps = [alice.ep, cust.ep, bob.ep];
        exchange_user_controls(&[&alice, &cust, &bob]).await;

        let dom = AccessDomainId::from_bytes([s.wrapping_add(0x90); 32]);
        alice
            .fab
            .create_domain(DomainGenesisSpec {
                domain: dom,
                parent_domain: None,
                initial_members: BTreeMap::from([
                    (cust.user.user_id(), GrantableRole::Editor),
                    (bob.user.user_id(), GrantableRole::Editor),
                ]),
            })
            .await
            .expect("create dom");
        cust.fab
            .sync_with_peer(alice.ep, dom)
            .await
            .expect("c sync");
        bob.fab.sync_with_peer(alice.ep, dom).await.expect("b sync");

        let phase_head = alice
            .local
            .domain_state(dom)
            .expect("ds")
            .expect("some")
            .head();
        let phase_secret = alice
            .local
            .domain_phase_secret(dom, phase_head)
            .expect("sec")
            .expect("some");
        let keys = derive_domain_blind_mailbox(dom, &phase_secret);
        let bucket = keys.mailbox_id;
        bob.fab.register_drop_bucket_domain(bucket, dom);

        // Create object with External blob chunk on Alice & sync to Bob.
        let blob0_bytes = vec![s.wrapping_add(0x33); 256];
        let sid0 = alice
            .local
            .begin_blob_write(dom, BlobCompressionPolicy::Off)
            .expect("begin0");
        alice
            .local
            .write_blob_chunk(sid0, &blob0_bytes)
            .await
            .expect("write0");
        let (blob0_ref, _lease0) = alice.local.commit_blob_write(sid0).await.expect("commit0");
        let spec = ObjectGenesisV1 {
            type_id: TypeId::new("core.file@1").expect("t"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            dag_policy: DagPolicy::mergeable(8).expect("dag"),
            flags: ObjectFlags::NONE,
            creator_user: alice.user.user_id(),
            creation_nonce: [s.wrapping_add(0x66); 32],
            initial_content_root: Some(RecordPayloadV1::External(blob0_ref.clone()).content_root()),
        };
        let (oid, mut tip_a) = alice
            .fab
            .create_object(
                dom,
                spec,
                Some(RecordPayloadV1::External(blob0_ref.clone())),
                BoundedCanonicalSet::singleton(node_substrate::RetentionRef::Blob(blob0_ref))
                    .expect("r"),
            )
            .await
            .expect("create obj");
        bob.fab
            .sync_with_peer(alice.ep, dom)
            .await
            .expect("b sync obj");

        // Anchor Bob's Drop cursor at seq=1 via initial live subscription.
        let sub_h = bob
            .fab
            .subscribe_drop(cust.ep, vec![keys.clone()])
            .await
            .expect("sub 1");
        let rid1 = alice
            .fab
            .append_record(AppendRecordRequest {
                domain: dom,
                object: oid,
                parents: BoundedCanonicalSet::singleton(tip_a).expect("p"),
                subkey: None,
                payload: RecordPayloadV1::Inline(InlinePayload::from_slice(b"msg-1").expect("i")),
                retained_refs: BoundedCanonicalSet::empty(),
            })
            .await
            .expect("a1");
        tip_a = rid1;
        let rec1 = alice
            .local
            .domain_records_async(dom)
            .await
            .expect("r")
            .into_iter()
            .find(|r| r.record_id() == rid1)
            .expect("r1");
        let _ = alice
            .fab
            .drop_put(
                cust.ep,
                &keys,
                DropEnvelopeV1::DomainRecord(rec1),
                DropTtlMs::new(10_000).expect("ttl"),
            )
            .await
            .expect("dp1");
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        sub_h.abort();

        // Partition Alice <-> Bob AND inject silent gossip drops!
        hub.set_partition(alice.ep, bob.ep, true);
        hub.set_silent_gossip_drop(alice.ep, bob.ep, true);

        // Alice writes 3 more records (one with External blob!) and drops #2 with short TTL, #3 with long TTL.
        let mut expected_blobs: Vec<(node_substrate::BlobRef, Vec<u8>)> = Vec::new();
        for k in 2u8..=4u8 {
            let (payload, refs) = if k == 4 {
                let data = vec![s.wrapping_add(k); 512];
                let sid_k = alice
                    .local
                    .begin_blob_write(dom, BlobCompressionPolicy::default())
                    .expect("begin k");
                alice
                    .local
                    .write_blob_chunk(sid_k, &data)
                    .await
                    .expect("write k");
                let (bref, _lease_k) = alice
                    .local
                    .commit_blob_write(sid_k)
                    .await
                    .expect("commit k");
                expected_blobs.push((bref.clone(), data));
                (
                    RecordPayloadV1::External(bref.clone()),
                    BoundedCanonicalSet::singleton(node_substrate::RetentionRef::Blob(bref))
                        .expect("rk"),
                )
            } else {
                (
                    RecordPayloadV1::Inline(
                        InlinePayload::from_slice(format!("offline-{seed}-{k}").as_bytes())
                            .expect("ik"),
                    ),
                    BoundedCanonicalSet::empty(),
                )
            };
            let rid = alice
                .fab
                .append_record(AppendRecordRequest {
                    domain: dom,
                    object: oid,
                    parents: BoundedCanonicalSet::singleton(tip_a).expect("pk"),
                    subkey: None,
                    payload,
                    retained_refs: refs,
                })
                .await
                .expect("ak");
            tip_a = rid;
            let rec = alice
                .local
                .domain_records_async(dom)
                .await
                .expect("r")
                .into_iter()
                .find(|r| r.record_id() == rid)
                .expect("rk");
            let ttl = if k == 2 {
                DropTtlMs::new(5_000).expect("5s")
            } else {
                DropTtlMs::new(60_000).expect("60s")
            };
            let _ = alice
                .fab
                .drop_put(cust.ep, &keys, DropEnvelopeV1::DomainRecord(rec), ttl)
                .await
                .expect("dpk");
        }

        // Chaos fault: either expire short-TTL item #2 (creating seq gap!) OR cold-reboot Custodian!
        if rng.next_usize(2) == 0 {
            env.advance_ms(8_000);
            let _ = cust
                .fab
                .sweep_expired_drop_items()
                .await
                .expect("sweep gap");
        } else {
            cust.cold_crash_reboot(&hub, &env, &all_eps).await;
        }

        // Bob reconnects to Custodian WHILE STILL PARTITIONED FROM ALICE!
        // `DropGapDetected` event MUST fire!
        let mut bob_events = bob.fab.watch();
        let sub_h2 = bob
            .fab
            .subscribe_drop(cust.ep, vec![keys.clone()])
            .await
            .expect("sub 2");
        let mut saw_gap_event = false;
        while let Ok(ev) = bob_events.try_recv() {
            if matches!(ev, FabricEvent::DropGapDetected { .. }) {
                saw_gap_event = true;
            }
        }
        assert!(
            saw_gap_event,
            "Bob MUST emit DropGapDetected on expiry gap or custodian reboot (seed={seed})"
        );
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        sub_h2.abort();

        // Now also cold-reboot Bob mid-chaos before partition heals!
        if rng.next_usize(2) == 0 {
            bob.cold_crash_reboot(&hub, &env, &all_eps).await;
            bob.fab.register_drop_bucket_domain(bucket, dom);
        }

        // Heal partition between Alice & Bob!
        hub.set_partition(alice.ep, bob.ep, false);
        hub.set_silent_gossip_drop(alice.ep, bob.ep, false);

        // Reconcile pending durable obligations ONLY (NO manual `sync_with_peer`!) —
        // proves durable `DropGapSync` survived BOTH partition AND Bob's cold crash-reboot!
        bob.fab.reconcile_obligations().await.expect("reconcile");
        let _ = bob.fab.drain_pending_dependencies().await;

        let recs_a: BTreeSet<_> = alice
            .local
            .domain_records_async(dom)
            .await
            .expect("ra")
            .into_iter()
            .map(|r| r.record_id())
            .collect();
        let recs_b: BTreeSet<_> = bob
            .local
            .domain_records_async(dom)
            .await
            .expect("rb")
            .into_iter()
            .map(|r| r.record_id())
            .collect();
        assert_eq!(
            recs_a, recs_b,
            "Alice and Bob diverged after Drop gap + partition + reboot (seed={seed})"
        );
        assert_eq!(
            alice.local.domain_state(dom).expect("da"),
            bob.local.domain_state(dom).expect("db"),
            "DomainState diverged between Alice and Bob (seed={seed})"
        );

        // Verify Bob can actually decrypt & read EVERY External blob chunk byte-for-byte!
        for (bref, expected_plain) in &expected_blobs {
            let fetched = bob
                .local
                .read_blob_range(bref, 0, u64::try_from(expected_plain.len()).expect("len"))
                .await
                .expect("bob read blob");
            assert_eq!(
                &fetched, expected_plain,
                "Blob plaintext mismatch on Bob after chaos sync (seed={seed})"
            );
        }

        alice.shutdown();
        cust.shutdown();
        bob.shutdown();
    }
}

/// Regression test for silent tail-expiry data loss under heterogeneous TTLs:
/// `seq = 1` (TTL = 60s, still alive) + `seq = 2` (TTL = 5s, expired & swept while Bob was offline).
/// When Bob reconnects with `cursor = 1`, Custodian MUST report `Empty { latest_seq: 2 }` for
/// `start_after = 1`, Bob MUST emit `DropGapDetected`, persist `DropGapSync` across partition +
/// cold reboot, and automatically recover `seq = 2` via `reconcile_obligations()`!
#[tokio::test]
async fn drop_heterogeneous_ttl_tail_expiry_gap_survives_partition_and_reboot() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(7777, 1_700_000_000_000));

    let mut alice = NodeRig::boot_fresh(
        &hub,
        &env,
        [0x71; 32],
        [0x81; 32],
        [0x91; 32],
        [0xA1; 32],
        StorageClass::Durable,
    )
    .await;
    let mut cust = NodeRig::boot_fresh(
        &hub,
        &env,
        [0x72; 32],
        [0x82; 32],
        [0x92; 32],
        [0xA2; 32],
        StorageClass::AlwaysOn,
    )
    .await;
    let mut bob = NodeRig::boot_fresh(
        &hub,
        &env,
        [0x73; 32],
        [0x83; 32],
        [0x93; 32],
        [0xA3; 32],
        StorageClass::Durable,
    )
    .await;
    let all_eps = [alice.ep, cust.ep, bob.ep];
    exchange_user_controls(&[&alice, &cust, &bob]).await;

    let dom = AccessDomainId::from_bytes([0xB7; 32]);
    alice
        .fab
        .create_domain(DomainGenesisSpec {
            domain: dom,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (cust.user.user_id(), GrantableRole::Editor),
                (bob.user.user_id(), GrantableRole::Editor),
            ]),
        })
        .await
        .expect("dom");
    cust.fab.sync_with_peer(alice.ep, dom).await.expect("c");
    bob.fab.sync_with_peer(alice.ep, dom).await.expect("b");

    let phase_head = alice
        .local
        .domain_state(dom)
        .expect("ds")
        .expect("some")
        .head();
    let phase_secret = alice
        .local
        .domain_phase_secret(dom, phase_head)
        .expect("sec")
        .expect("some");
    let keys = derive_domain_blind_mailbox(dom, &phase_secret);
    let bucket = keys.mailbox_id;
    bob.fab.register_drop_bucket_domain(bucket, dom);

    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.log@1").expect("t"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: alice.user.user_id(),
        creation_nonce: [0xC7; 32],
        initial_content_root: None,
    };
    let (oid, rid0) = alice
        .fab
        .create_object(dom, spec, None, BoundedCanonicalSet::empty())
        .await
        .expect("obj");
    bob.fab.sync_with_peer(alice.ep, dom).await.expect("sync 0");

    // 1. seq=1 has LONG TTL (60s); Bob receives it via subscribe_drop -> cursor = 1.
    let sub1 = bob
        .fab
        .subscribe_drop(cust.ep, vec![keys.clone()])
        .await
        .expect("sub1");
    let rid1 = alice
        .fab
        .append_record(AppendRecordRequest {
            domain: dom,
            object: oid,
            parents: BoundedCanonicalSet::singleton(rid0).expect("p0"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                InlinePayload::from_slice(b"long-ttl-seq-1").expect("i"),
            ),
            retained_refs: BoundedCanonicalSet::empty(),
        })
        .await
        .expect("r1");
    let rec1 = alice
        .local
        .domain_records_async(dom)
        .await
        .expect("recs")
        .into_iter()
        .find(|r| r.record_id() == rid1)
        .expect("rec1");
    let _ = alice
        .fab
        .drop_put(
            cust.ep,
            &keys,
            DropEnvelopeV1::DomainRecord(rec1),
            DropTtlMs::new(60_000).expect("60s"),
        )
        .await
        .expect("dp1");
    tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    sub1.abort();

    // 2. Partition Alice <-> Bob, upload seq=2 with SHORT TTL (5s), expire & sweep seq=2 while seq=1 stays alive!
    hub.set_partition(alice.ep, bob.ep, true);
    let rid2 = alice
        .fab
        .append_record(AppendRecordRequest {
            domain: dom,
            object: oid,
            parents: BoundedCanonicalSet::singleton(rid1).expect("p1"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                InlinePayload::from_slice(b"short-ttl-seq-2").expect("i"),
            ),
            retained_refs: BoundedCanonicalSet::empty(),
        })
        .await
        .expect("r2");
    let rec2 = alice
        .local
        .domain_records_async(dom)
        .await
        .expect("recs")
        .into_iter()
        .find(|r| r.record_id() == rid2)
        .expect("rec2");
    let _ = alice
        .fab
        .drop_put(
            cust.ep,
            &keys,
            DropEnvelopeV1::DomainRecord(rec2),
            DropTtlMs::new(5_000).expect("5s"),
        )
        .await
        .expect("dp2");

    env.advance_ms(8_000);
    assert_eq!(
        cust.fab.sweep_expired_drop_items().await.expect("sweep"),
        1,
        "only seq=2 should expire while seq=1 remains active"
    );
    assert_eq!(cust.fab.custodian_stored_count(bucket), 1);

    // 3. Bob reconnects while Alice is STILL partitioned -> MUST detect tail-expiry gap on Hello!
    let mut bob_events = bob.fab.watch();
    let sub2 = bob
        .fab
        .subscribe_drop(cust.ep, vec![keys.clone()])
        .await
        .expect("sub2");
    let mut saw_gap = false;
    while let Ok(ev) = bob_events.try_recv() {
        if matches!(ev, FabricEvent::DropGapDetected { .. }) {
            saw_gap = true;
        }
    }
    assert!(
        saw_gap,
        "tail expiry (seq=1 alive, seq=2 expired) MUST emit DropGapDetected on Hello"
    );
    sub2.abort();

    // 4. Bob suffers a sudden cold crash-reboot BEFORE partition heals!
    bob.cold_crash_reboot(&hub, &env, &all_eps).await;

    // 5. Partition heals -> reconcile_obligations() ALONE must recover rid2!
    hub.set_partition(alice.ep, bob.ep, false);
    bob.fab.reconcile_obligations().await.expect("reconcile");
    let bob_rids: BTreeSet<_> = bob
        .local
        .domain_records_async(dom)
        .await
        .expect("bob recs")
        .into_iter()
        .map(|r| r.record_id())
        .collect();
    assert!(
        bob_rids.contains(&rid2),
        "Bob MUST recover tail-expired rid2 via durable DropGapSync after partition + reboot"
    );

    alice.shutdown();
    cust.shutdown();
    bob.shutdown();
}

/// Fault-injection DST on Custodian `DropPut` under `FlushAfterDurable` I/O failure:
/// `put_pinned_opaque_chunk` persists `seq = 1` durably on disk and THEN fails with
/// `IndeterminateCommit`. After `cust.fab.recover_from_store()`, Custodian MUST restore
/// `seq = 1`, `custodian_stored_count == 1`, exact `custodian_active_bytes > 0`, and assign
/// `seq = 2` (NEVER clobbering `seq = 1`!) to the next `DropPut`.
#[tokio::test]
async fn drop_custodian_indeterminate_commit_recover_from_store_preserves_seq_and_quota() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(8888, 1_700_000_000_000));

    let mut alice = NodeRig::boot_fresh(
        &hub,
        &env,
        [0xE1; 32],
        [0xE2; 32],
        [0xE3; 32],
        [0xE4; 32],
        StorageClass::Durable,
    )
    .await;
    let mut cust = NodeRig::boot_fresh(
        &hub,
        &env,
        [0xF1; 32],
        [0xF2; 32],
        [0xF3; 32],
        [0xF4; 32],
        StorageClass::AlwaysOn,
    )
    .await;
    exchange_user_controls(&[&alice, &cust]).await;

    let dom = AccessDomainId::from_bytes([0xD8; 32]);
    alice
        .fab
        .create_domain(DomainGenesisSpec {
            domain: dom,
            parent_domain: None,
            initial_members: BTreeMap::from([(cust.user.user_id(), GrantableRole::Editor)]),
        })
        .await
        .expect("dom");
    cust.fab.sync_with_peer(alice.ep, dom).await.expect("c");

    // Suppress background gossip so the injected FlushAfterDurable fault deterministically hits
    // Custodian's `handle_drop_put_request` rather than an async gossip admission task.
    hub.set_silent_gossip_drop(alice.ep, cust.ep, true);

    let phase_head = alice
        .local
        .domain_state(dom)
        .expect("ds")
        .expect("some")
        .head();
    let phase_secret = alice
        .local
        .domain_phase_secret(dom, phase_head)
        .expect("sec")
        .expect("some");
    let keys = derive_domain_blind_mailbox(dom, &phase_secret);
    let bucket = keys.mailbox_id;

    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.log@1").expect("t"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: alice.user.user_id(),
        creation_nonce: [0xD9; 32],
        initial_content_root: None,
    };
    let (oid, rid0) = alice
        .fab
        .create_object(dom, spec, None, BoundedCanonicalSet::empty())
        .await
        .expect("obj");
    let rid1 = alice
        .fab
        .append_record(AppendRecordRequest {
            domain: dom,
            object: oid,
            parents: BoundedCanonicalSet::singleton(rid0).expect("p0"),
            subkey: None,
            payload: RecordPayloadV1::Inline(InlinePayload::from_slice(b"fault-seq-1").expect("i")),
            retained_refs: BoundedCanonicalSet::empty(),
        })
        .await
        .expect("r1");
    let rid2 = alice
        .fab
        .append_record(AppendRecordRequest {
            domain: dom,
            object: oid,
            parents: BoundedCanonicalSet::singleton(rid1).expect("p1"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                InlinePayload::from_slice(b"post-recover-2").expect("i"),
            ),
            retained_refs: BoundedCanonicalSet::empty(),
        })
        .await
        .expect("r2");

    let recs = alice.local.domain_records_async(dom).await.expect("recs");
    let rec1 = recs
        .iter()
        .find(|r| r.record_id() == rid1)
        .expect("rec1")
        .clone();
    let rec2 = recs
        .iter()
        .find(|r| r.record_id() == rid2)
        .expect("rec2")
        .clone();

    // Inject FlushAfterDurable fault on Custodian: `seq = 1` lands durably on disk, then fails!
    cust.store.set_fail_next_flush_after_durable(true);
    let fault_res = alice
        .fab
        .drop_put(
            cust.ep,
            &keys,
            DropEnvelopeV1::DomainRecord(rec1),
            DropTtlMs::new(60_000).expect("60s"),
        )
        .await;
    assert!(
        fault_res.is_err() || !matches!(fault_res, Ok(DropPutDecision::Accepted { .. })),
        "injected FlushAfterDurable must fail DropPut"
    );
    assert!(
        cust.local.is_commit_indeterminate(),
        "custodian L2 latch MUST be active after FlushAfterDurable"
    );

    // In-place recovery from durable store MUST restore `seq = 1` and bump `next_seq` to 2!
    cust.fab.recover_from_store().await.expect("recover cust");
    assert!(!cust.local.is_commit_indeterminate());
    assert_eq!(
        cust.fab.custodian_stored_count(bucket),
        1,
        "recovered custodian MUST see durable seq=1 item"
    );
    assert!(
        cust.fab.custodian_active_bytes().expect("ab") > 0,
        "recovered custodian active_bytes MUST include durable seq=1"
    );

    // Next DropPut MUST receive seq == 2 (NEVER clobbering seq == 1)!
    let next_dec = alice
        .fab
        .drop_put(
            cust.ep,
            &keys,
            DropEnvelopeV1::DomainRecord(rec2),
            DropTtlMs::new(60_000).expect("60s"),
        )
        .await
        .expect("post-recover put");
    match next_dec {
        DropPutDecision::Accepted { seq, .. } => {
            assert_eq!(
                seq.get(),
                2,
                "post-recovery DropPut MUST allocate seq=2 without clobbering seq=1"
            );
        }
        other => panic!("expected Accepted seq=2 after recovery, got {other:?}"),
    }
    assert_eq!(cust.fab.custodian_stored_count(bucket), 2);

    alice.shutdown();
    cust.shutdown();
}

#[tokio::test]
async fn paginated_object_records_and_domain_members_exceeding_max_page_size() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(42, 1_700_000_000_000));
    let mut alice = NodeRig::boot_fresh(
        &hub,
        &env,
        [11u8; 32],
        [12u8; 32],
        [13u8; 32],
        [14u8; 32],
        StorageClass::Durable,
    )
    .await;

    // 1. Domain with 270 effective members (> 256 hard page cap)
    let mut member_ids = Vec::with_capacity(269);
    for i in 0u16..269 {
        let mut user_seed = [0u8; 32];
        user_seed[0] = 0xAA;
        user_seed[1..3].copy_from_slice(&i.to_be_bytes());
        let mut dev_seed = [0u8; 32];
        dev_seed[0] = 0xBB;
        dev_seed[1..3].copy_from_slice(&i.to_be_bytes());
        let u = UserIdentity::from_seed(user_seed);
        let d = DeviceIdentity::from_seed(u.user_id(), dev_seed);
        let uc = UserControlRecordV1::sign_genesis(
            &u,
            UserControlOp::AuthorizeDevice {
                device: d.device_id(),
                hpke_pubkey: d.hpke_public_key(),
            },
        );
        alice
            .local
            .apply_user_control(uc)
            .await
            .expect("auth member device");
        member_ids.push(u.user_id());
    }
    let dom = AccessDomainId::from_bytes([0x77; 32]);
    let mut initial_members = BTreeMap::new();
    for &uid in member_ids.iter().take(64) {
        initial_members.insert(uid, GrantableRole::Editor);
    }
    alice
        .fab
        .create_domain(DomainGenesisSpec {
            domain: dom,
            parent_domain: None,
            initial_members,
        })
        .await
        .expect("create domain");
    for &uid in member_ids.iter().skip(64) {
        alice
            .fab
            .apply_domain_control(
                dom,
                node_substrate::DomainControlOp::SetMemberRole {
                    user: uid,
                    role: GrantableRole::Editor,
                },
            )
            .await
            .expect("add member");
    }

    let mut paged_members = Vec::new();
    let mut member_cursor = None;
    let mut pages = 0usize;
    let mut seen_rev = None;
    loop {
        let page = alice
            .fab
            .query_domain_members(peer_fabric::RosterPageQuery {
                domain: dom,
                cursor: member_cursor,
                limit: peer_fabric::RosterPageLimit::DEFAULT,
            })
            .await
            .expect("query_domain_members page");
        pages += 1;
        assert!(page.items().len() <= 64);
        if let Some(prev) = seen_rev {
            assert_eq!(prev, page.snapshot_rev());
        } else {
            seen_rev = Some(page.snapshot_rev());
        }
        let (items, next, _) = page.into_parts();
        paged_members.extend(items);
        match next {
            Some(c) => member_cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(pages, 5, "270 members at 64/page must span 5 pages");
    assert_eq!(paged_members.len(), 270);
    for pair in paged_members.windows(2) {
        assert!(
            pair[0].0 < pair[1].0,
            "roster pages must be strictly sorted by UserId"
        );
    }
    let full_members = alice
        .fab
        .domain_members(dom)
        .await
        .expect("domain_members aggregate");
    assert_eq!(paged_members, full_members);

    // 2. Object with 270 records (> 256 hard page cap)
    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("core.file@1").expect("type"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        flags: ObjectFlags::NONE,
        creator_user: alice.user.user_id(),
        creation_nonce: [0x55; 32],
        initial_content_root: None,
    };
    let (obj, mut head) = alice
        .fab
        .create_object(dom, spec, None, BoundedCanonicalSet::empty())
        .await
        .expect("create object");

    for i in 0u16..269 {
        let parents = BoundedCanonicalSet::singleton(head).expect("parent");
        let payload = RecordPayloadV1::Inline(
            InlinePayload::new(format!("rec-{i}").into_bytes()).expect("inline"),
        );
        head = alice
            .fab
            .append_record(AppendRecordRequest {
                domain: dom,
                object: obj,
                parents,
                subkey: None,
                payload,
                retained_refs: BoundedCanonicalSet::empty(),
            })
            .await
            .expect("append record");
    }

    let mut paged_records = Vec::new();
    let mut rec_cursor = None;
    let mut rec_pages = 0usize;
    let mut rec_rev = None;
    loop {
        let page = alice
            .fab
            .query_object_records(peer_fabric::ObjectRecordQuery {
                domain: dom,
                object: obj,
                scope: peer_fabric::RefScope::Object,
                direction: peer_fabric::ScanDirection::Forward,
                cursor: rec_cursor,
                limit: peer_fabric::ObjectRecordPageLimit::DEFAULT,
            })
            .await
            .expect("query_object_records page");
        rec_pages += 1;
        assert!(page.items().len() <= 64);
        if let Some(prev) = rec_rev {
            assert_eq!(prev, page.snapshot_rev());
        } else {
            rec_rev = Some(page.snapshot_rev());
        }
        let (items, next, _) = page.into_parts();
        paged_records.extend(items);
        match next {
            Some(c) => rec_cursor = Some(c),
            None => break,
        }
    }
    assert_eq!(rec_pages, 5, "270 records at 64/page must span 5 pages");
    assert_eq!(paged_records.len(), 270);
    for pair in paged_records.windows(2) {
        assert!(
            (pair[0].causal_height, pair[0].record_id) < (pair[1].causal_height, pair[1].record_id),
            "record pages must be strictly sorted by (causal_height, record_id)"
        );
    }
    let full_records = alice
        .fab
        .list_object_records(dom, obj)
        .await
        .expect("list_object_records aggregate");
    assert_eq!(paged_records, full_records);

    alice.shutdown();
}
