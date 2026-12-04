//! Adversarial stateful fuzzing for bootstrap ceremonies (`CeremonyKindV1::{Pairing, Invitation,
//! Recovery}` over `SPACEKERNEL_ALPN`) across `replica-kernel`, `node-substrate`, and `peer-fabric`.
//!
//! Targets security & liveness invariants under hostile networks, concurrent races, replays,
//! clock jumps, and cold crash-reboots:
//! - Pairing: endpoint binding, offer TTL enforcement on `approve_pairing`, concurrent
//!   `approve`/`reject` race freedom (zero duplicate/orphan `AuthorizeDevice` writes),
//!   one-shot bootstrap delivery, poll nonce replay & cap resilience.
//! - Invitations: full on-chain `JoinGrantSpec` equality (prevents forged issuer/role/history/expiry
//!   over a leaked secret), `claimer_endpoint == inbound.peer`, consistent `now_secs >= exp` expiry
//!   across host cold reboots, foreign `DomainControl` rejection on claimer, and grant cap/revocation.
//! - Recovery: fail-closed check for already-initialized callers before consuming remote single-use
//!   assist secrets, concurrent `Start`/`Prove` single-use atomicity, malicious helper chain validation.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;

use bytes::Bytes;
use node_substrate::hal::{AlpnId, EnvPort, KeyPort, RawNetPort, RawStorePort};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, CeremonySecret, DeviceIdentity, DomainControlOp, DomainInvitationV1,
    EndpointId, GrantAudience, GrantableRole, InvitationBundleV1, InvitationEntrypoint,
    InvitationId, InvitationWireReq, InvitationWireResp, JoinGrantSpec, LocalNode, PairingWireReq,
    PairingWireResp, RecoveryAssistBundleV1, RecoveryWireReq, RecoveryWireResp, SpaceId,
    UserControlOp, UserControlRecordV1, UserIdentity, WireValue,
};
use peer_fabric::{
    ApproverPairingStateSnapshot, CeremonyKindV1, ConnectionPreambleV1, DomainGenesisSpec,
    EnrolleePairingPhase, FabricCeremonies, FabricDataPlane, FabricNode, InvitationClaimPhase,
    PeerCaps, ProtocolFlags, SPACEKERNEL_ALPN, StorageClass,
};
use tokio::task::JoinHandle;

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        usize::try_from(self.next_u64() % (bound as u64)).expect("fits usize")
    }

    fn next_bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.as_chunks_mut::<8>().0 {
            *chunk = self.next_u64().to_le_bytes();
        }
        out
    }
}

struct NodeRig {
    user: Option<UserIdentity>,
    dev: Option<DeviceIdentity>,
    ep: EndpointId,
    store: Arc<InMemoryRawStore>,
    key: Arc<InMemoryKey>,
    env: Arc<DeterministicEnv>,
    local: Arc<LocalNode>,
    fab: Arc<FabricNode>,
    tasks: Vec<JoinHandle<()>>,
}

impl NodeRig {
    async fn boot_initialized(
        hub: &InMemoryNetHub,
        env: &Arc<DeterministicEnv>,
        user_seed: [u8; 32],
        dev_seed: [u8; 32],
        ep_seed: [u8; 32],
        key_seed: [u8; 32],
    ) -> Self {
        let user = UserIdentity::from_seed(user_seed);
        let dev = DeviceIdentity::from_seed(user.user_id(), dev_seed);
        let ep = EndpointId::from_bytes(ep_seed);
        let store = Arc::new(InMemoryRawStore::new());
        let key = Arc::new(InMemoryKey::from_seed(key_seed));
        let local = LocalNode::boot_from_store(
            dev.clone(),
            hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
            Arc::clone(&store) as Arc<dyn RawStorePort>,
            Arc::clone(&key) as Arc<dyn KeyPort>,
            Arc::clone(env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("boot initialized local");
        let uc0 = UserControlRecordV1::sign_genesis(
            &user,
            UserControlOp::AuthorizeDevice {
                device: dev.device_id(),
                hpke_pubkey: dev.hpke_public_key(),
            },
        );
        local.apply_user_control(uc0).await.expect("auth dev");
        local
            .apply_device_endpoint_beacon(
                node_substrate::DeviceEndpointBeaconV1::sign(&dev, ep, 0, Vec::new())
                    .expect("beacon"),
            )
            .await
            .expect("set ep beacon");
        let caps = PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(256 * 1024).expect("nz"),
            ProtocolFlags::V1,
        );
        let fab = FabricNode::boot(Arc::clone(&local), caps)
            .await
            .expect("boot fab");
        let tasks = fab.spawn_handlers();
        Self {
            user: Some(user),
            dev: Some(dev),
            ep,
            store,
            key,
            env: Arc::clone(env),
            local,
            fab,
            tasks,
        }
    }

    async fn boot_uninitialized(
        hub: &InMemoryNetHub,
        env: &Arc<DeterministicEnv>,
        ep_seed: [u8; 32],
        key_seed: [u8; 32],
    ) -> Self {
        let ep = EndpointId::from_bytes(ep_seed);
        let store = Arc::new(InMemoryRawStore::new());
        let key = Arc::new(InMemoryKey::from_seed(key_seed));
        let local = LocalNode::open_store(
            hub.register_endpoint(ep) as Arc<dyn RawNetPort>,
            Arc::clone(&store) as Arc<dyn RawStorePort>,
            Arc::clone(&key) as Arc<dyn KeyPort>,
            Arc::clone(env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("boot uninitialized local");
        let caps = PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(256 * 1024).expect("nz"),
            ProtocolFlags::V1,
        );
        let fab = FabricNode::boot(Arc::clone(&local), caps)
            .await
            .expect("boot uninitialized fab");
        let tasks = fab.spawn_handlers();
        Self {
            user: None,
            dev: None,
            ep,
            store,
            key,
            env: Arc::clone(env),
            local,
            fab,
            tasks,
        }
    }

    async fn cold_reboot(&mut self, hub: &InMemoryNetHub) {
        for t in self.tasks.drain(..) {
            t.abort();
        }
        let recovered = Arc::new(self.store.crash_and_recover());
        let dev = self.dev.clone().expect("reboot requires initialized dev");
        let local = LocalNode::boot_from_store(
            dev,
            hub.register_endpoint(self.ep) as Arc<dyn RawNetPort>,
            Arc::clone(&recovered) as Arc<dyn RawStorePort>,
            Arc::clone(&self.key) as Arc<dyn KeyPort>,
            Arc::clone(&self.env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("boot_from_store reboot");
        let caps = PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(256 * 1024).expect("nz"),
            ProtocolFlags::V1,
        );
        let fab = FabricNode::boot(Arc::clone(&local), caps)
            .await
            .expect("boot fab reboot");
        let tasks = fab.spawn_handlers();
        self.store = recovered;
        self.local = local;
        self.fab = fab;
        self.tasks = tasks;
    }

    fn shutdown(self) {
        for t in self.tasks {
            t.abort();
        }
    }
}

async fn raw_pairing_rpc(
    caller_net: Arc<dyn RawNetPort>,
    target: EndpointId,
    req: &PairingWireReq,
) -> PairingWireResp {
    let conn = caller_net
        .connect(
            target,
            AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn"),
        )
        .await
        .expect("connect pairing");
    let stream = conn.open_bi().await.expect("open pairing");
    stream
        .send_frame(Bytes::from(
            ConnectionPreambleV1::Ceremony(CeremonyKindV1::Pairing).to_canonical_bytes(),
        ))
        .await
        .expect("send preamble");
    stream
        .send_frame(Bytes::from(req.to_canonical_bytes()))
        .await
        .expect("send pairing");
    let raw = stream
        .recv_frame()
        .await
        .expect("recv pairing")
        .expect("some resp");
    stream.close().await;
    conn.close().await;
    PairingWireResp::from_canonical_bytes(&raw).expect("decode pairing resp")
}

async fn raw_invitation_rpc(
    caller_net: Arc<dyn RawNetPort>,
    target: EndpointId,
    req: &InvitationWireReq,
) -> InvitationWireResp {
    let conn = caller_net
        .connect(
            target,
            AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn"),
        )
        .await
        .expect("connect invite");
    let stream = conn.open_bi().await.expect("open invite");
    stream
        .send_frame(Bytes::from(
            ConnectionPreambleV1::Ceremony(CeremonyKindV1::Invitation).to_canonical_bytes(),
        ))
        .await
        .expect("send preamble");
    stream
        .send_frame(Bytes::from(req.to_canonical_bytes()))
        .await
        .expect("send invite");
    let raw = stream
        .recv_frame()
        .await
        .expect("recv invite")
        .expect("some resp");
    stream.close().await;
    conn.close().await;
    InvitationWireResp::from_canonical_bytes(&raw).expect("decode invite resp")
}

#[tokio::test]
async fn pairing_ceremony_concurrent_races_expiry_replay_and_hijack_fuzz() {
    for seed in 1u64..=12 {
        let mut rng = XorShift64::new(seed * 0xA5A5_1234 + 7);
        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(seed * 997, 1_720_000_000_000));

        let approver = NodeRig::boot_initialized(
            &hub,
            &env,
            rng.next_bytes32(),
            rng.next_bytes32(),
            rng.next_bytes32(),
            rng.next_bytes32(),
        )
        .await;
        let intruder = NodeRig::boot_initialized(
            &hub,
            &env,
            rng.next_bytes32(),
            rng.next_bytes32(),
            rng.next_bytes32(),
            rng.next_bytes32(),
        )
        .await;
        let approver_user = approver.user.as_ref().expect("user").user_id();

        // Create root + managed child domain on approver so bootstrap delivery exercises topological sort.
        let root_dom = AccessDomainId::from_bytes(rng.next_bytes32());
        let child_dom = AccessDomainId::from_bytes(rng.next_bytes32());
        approver
            .fab
            .create_domain(DomainGenesisSpec {
                domain: root_dom,
                parent_domain: None,
                initial_members: BTreeMap::new(),
            })
            .await
            .expect("root dom");
        approver
            .fab
            .create_domain(DomainGenesisSpec {
                domain: child_dom,
                parent_domain: Some(root_dom),
                initial_members: BTreeMap::new(),
            })
            .await
            .expect("child dom");

        // 1. Expired offer MUST NOT be approvable and MUST NOT authorize candidate on-chain!
        {
            let offer = approver.fab.create_pairing_offer().await.expect("offer");
            let enrollee =
                NodeRig::boot_uninitialized(&hub, &env, rng.next_bytes32(), rng.next_bytes32())
                    .await;
            let snap = enrollee
                .fab
                .join_pairing(offer.clone())
                .await
                .expect("join");
            assert_eq!(snap.phase, EnrolleePairingPhase::ApproverVerified);
            let uc_before = approver
                .local
                .user_control_records(approver_user)
                .expect("uc")
                .len();

            // Advance monotonic clock past 10-minute pairing offer TTL!
            env.advance_ms(10 * 60 * 1000 + 1);

            let approve_res = approver.fab.approve_pairing(offer.offer.ceremony).await;
            assert!(
                approve_res.is_err(),
                "approve_pairing MUST reject expired offer (seed={seed})"
            );
            let uc_after = approver
                .local
                .user_control_records(approver_user)
                .expect("uc")
                .len();
            assert_eq!(
                uc_before, uc_after,
                "expired approve_pairing MUST NOT commit AuthorizeDevice to UserControl (seed={seed})"
            );
            assert!(
                !approver
                    .local
                    .is_device_active(node_substrate::DeviceRef {
                        user: approver_user,
                        device: snap.device,
                    })
                    .expect("active"),
                "expired candidate device MUST remain unauthorized (seed={seed})"
            );
            enrollee.shutdown();
        }

        // 2. Concurrent approve vs approve race MUST authorize candidate AT MOST ONCE (no duplicate UserControl ops)!
        {
            let offer = approver.fab.create_pairing_offer().await.expect("offer2");
            let enrollee =
                NodeRig::boot_uninitialized(&hub, &env, rng.next_bytes32(), rng.next_bytes32())
                    .await;
            let join_snap = enrollee
                .fab
                .join_pairing(offer.clone())
                .await
                .expect("join2");
            assert_eq!(join_snap.phase, EnrolleePairingPhase::ApproverVerified);

            // Intruder attacks while Verified:
            // (a) Spoofed candidate_endpoint != inbound.peer
            let fake_cand = DeviceIdentity::from_seed(approver_user, rng.next_bytes32());
            let spoof_ep = EndpointId::from_bytes(rng.next_bytes32());
            let spoof_sig = PairingWireReq::sign_join(
                &fake_cand,
                offer.offer.ceremony,
                &offer.offer.secret,
                spoof_ep,
            );
            let spoof_beacon =
                node_substrate::DeviceEndpointBeaconV1::sign(&fake_cand, spoof_ep, 0, Vec::new())
                    .expect("spoof beacon");
            let spoof_resp = raw_pairing_rpc(
                intruder.local.raw_net(),
                approver.ep,
                &PairingWireReq::Join {
                    ceremony: offer.offer.ceremony,
                    secret: offer.offer.secret.clone(),
                    candidate_device: fake_cand.device_id(),
                    candidate_hpke: fake_cand.hpke_public_key(),
                    candidate_endpoint: spoof_ep,
                    candidate_beacon: Box::new(spoof_beacon),
                    candidate_sig: spoof_sig,
                },
            )
            .await;
            assert!(matches!(spoof_resp, PairingWireResp::Rejected { .. }));

            // (b) Hijack attempt from intruder's own real endpoint on already-Verified ceremony
            let hijack_sig = PairingWireReq::sign_join(
                &fake_cand,
                offer.offer.ceremony,
                &offer.offer.secret,
                intruder.ep,
            );
            let hijack_beacon = node_substrate::DeviceEndpointBeaconV1::sign(
                &fake_cand,
                intruder.ep,
                0,
                Vec::new(),
            )
            .expect("hijack beacon");
            let hijack_resp = raw_pairing_rpc(
                intruder.local.raw_net(),
                approver.ep,
                &PairingWireReq::Join {
                    ceremony: offer.offer.ceremony,
                    secret: offer.offer.secret.clone(),
                    candidate_device: fake_cand.device_id(),
                    candidate_hpke: fake_cand.hpke_public_key(),
                    candidate_endpoint: intruder.ep,
                    candidate_beacon: Box::new(hijack_beacon),
                    candidate_sig: hijack_sig,
                },
            )
            .await;
            assert!(matches!(hijack_resp, PairingWireResp::Rejected { .. }));

            // (c) Already-initialized node MUST NOT be allowed to call join_pairing!
            assert!(
                intruder.fab.join_pairing(offer.clone()).await.is_err(),
                "initialized node must reject join_pairing"
            );

            // Now race TWO concurrent approve_pairing calls!
            let uc_before = approver
                .local
                .user_control_records(approver_user)
                .expect("uc")
                .len();
            let (r1, r2) = tokio::join!(
                approver.fab.approve_pairing(offer.offer.ceremony),
                approver.fab.approve_pairing(offer.offer.ceremony),
            );
            let ok_count = usize::from(r1.is_ok()) + usize::from(r2.is_ok());
            assert_eq!(
                ok_count, 1,
                "exactly ONE concurrent approve_pairing may succeed (seed={seed})"
            );
            let uc_after = approver
                .local
                .user_control_records(approver_user)
                .expect("uc")
                .len();
            assert_eq!(
                uc_after - uc_before,
                1,
                "concurrent approve_pairing MUST write exactly 1 UserControl op (AuthorizeDevice), never duplicates (seed={seed})"
            );

            // Enrollee polls -> becomes Enrolled with BOTH root + child domains!
            let enrolled = enrollee
                .fab
                .enrollee_pairing_status()
                .await
                .expect("poll")
                .expect("some");
            assert_eq!(enrolled.phase, EnrolleePairingPhase::Enrolled);
            let enrolled_doms: BTreeSet<AccessDomainId> = enrollee
                .local
                .list_domains()
                .expect("doms")
                .into_iter()
                .collect();
            assert!(enrolled_doms.contains(&root_dom));
            assert!(enrolled_doms.contains(&child_dom));

            // One-shot consumption: any subsequent Poll (even with fresh nonce) MUST be rejected!
            let poll_nonce = rng.next_bytes32();
            let fake_poll_sig = PairingWireReq::sign_poll(
                &fake_cand,
                offer.offer.ceremony,
                &offer.offer.secret,
                &poll_nonce,
            );
            let post_resp = raw_pairing_rpc(
                intruder.local.raw_net(),
                approver.ep,
                &PairingWireReq::Poll {
                    ceremony: offer.offer.ceremony,
                    secret: offer.offer.secret.clone(),
                    candidate_device: fake_cand.device_id(),
                    poll_nonce,
                    candidate_sig: fake_poll_sig,
                },
            )
            .await;
            assert!(matches!(post_resp, PairingWireResp::Rejected { .. }));

            enrollee.shutdown();
        }

        // 3. Concurrent approve vs reject race: invariant — NEVER authorized-on-chain while state==Rejected!
        {
            let offer = approver.fab.create_pairing_offer().await.expect("offer3");
            let enrollee =
                NodeRig::boot_uninitialized(&hub, &env, rng.next_bytes32(), rng.next_bytes32())
                    .await;
            let join_snap = enrollee
                .fab
                .join_pairing(offer.clone())
                .await
                .expect("join3");
            let (app_res, rej_res) = tokio::join!(
                approver.fab.approve_pairing(offer.offer.ceremony),
                approver.fab.reject_pairing(offer.offer.ceremony),
            );
            let list = approver.fab.list_pairings().await.expect("list");
            let cur = list
                .iter()
                .find(|p| p.ceremony == offer.offer.ceremony)
                .expect("entry");
            let dev_active = approver
                .local
                .is_device_active(node_substrate::DeviceRef {
                    user: approver_user,
                    device: join_snap.device,
                })
                .expect("active");
            if matches!(cur.state, ApproverPairingStateSnapshot::Rejected { .. }) {
                assert!(
                    !dev_active,
                    "REJECTED pairing MUST NEVER have authorized candidate device on-chain (seed={seed}, app_res={app_res:?}, rej_res={rej_res:?})"
                );
            } else {
                assert!(
                    matches!(cur.state, ApproverPairingStateSnapshot::Approved { .. })
                        && dev_active
                        && app_res.is_ok(),
                    "APPROVED pairing must have active device (seed={seed})"
                );
            }
            enrollee.shutdown();
        }

        approver.shutdown();
        intruder.shutdown();
    }
}

#[tokio::test]
async fn invitation_ceremony_forgery_endpoint_spoof_expiry_and_reboot_fuzz() {
    for seed in 1u64..=12 {
        let mut rng = XorShift64::new(seed * 0x517C_C1B7 + 19);
        let hub = InMemoryNetHub::new();
        let start_wall_ms = 1_730_000_000_000u64;
        let env = Arc::new(DeterministicEnv::new(seed * 733, start_wall_ms));

        let mut host = NodeRig::boot_initialized(
            &hub,
            &env,
            rng.next_bytes32(),
            rng.next_bytes32(),
            rng.next_bytes32(),
            rng.next_bytes32(),
        )
        .await;
        let alice = NodeRig::boot_initialized(
            &hub,
            &env,
            rng.next_bytes32(),
            rng.next_bytes32(),
            rng.next_bytes32(),
            rng.next_bytes32(),
        )
        .await;
        let mallory = NodeRig::boot_initialized(
            &hub,
            &env,
            rng.next_bytes32(),
            rng.next_bytes32(),
            rng.next_bytes32(),
            rng.next_bytes32(),
        )
        .await;
        let bob = NodeRig::boot_initialized(
            &hub,
            &env,
            rng.next_bytes32(),
            rng.next_bytes32(),
            rng.next_bytes32(),
            rng.next_bytes32(),
        )
        .await;

        let alice_uid = alice.user.as_ref().expect("u").user_id();
        let bob_uid = bob.user.as_ref().expect("u").user_id();
        let mallory_dev = mallory.dev.as_ref().expect("d");
        let alice_dev = alice.dev.as_ref().expect("d");

        let dom = AccessDomainId::from_bytes(rng.next_bytes32());
        let space = SpaceId::from_bytes(*dom.as_bytes());
        host.fab
            .create_domain(DomainGenesisSpec {
                domain: dom,
                parent_domain: None,
                initial_members: BTreeMap::new(),
            })
            .await
            .expect("dom");

        // Advance phase once before issuing invitations.
        let _ = host
            .fab
            .apply_domain_control(
                dom,
                DomainControlOp::SetDomainMeta {
                    label: Some(format!("space-{seed}")),
                    app_tag: None,
                },
            )
            .await
            .expect("meta");

        // 1. Issue Targeted grant for Alice with strict expiry T+60s.
        let exp_secs = (start_wall_ms / 1000) + 60;
        let (_grant_id, bundle) = host
            .fab
            .create_invitation(
                dom,
                Some(space),
                GrantableRole::Viewer,
                GrantAudience::Targeted(alice_uid),
                NonZeroU64::new(exp_secs),
                Some("fuzz-space".into()),
            )
            .await
            .expect("create invite");

        // Attack A: Mallory steals `grant_id` + `secret` and forges a self-signed `DomainInvitationV1`
        // with elevated role (Manager), Open audience, and no expiry!
        {
            let forged_grant = JoinGrantSpec {
                grant_id: bundle.invitation.grant.grant_id,
                issuer: mallory_dev.device_ref(),
                role: GrantableRole::Manager,
                audience: GrantAudience::Open { max_uses: None },
                expires_at_unix_secs: None,
            };
            let forged_inv = DomainInvitationV1::sign(
                forged_grant,
                dom,
                Some(space),
                bundle.invitation.secret.clone(),
                mallory_dev,
                host.ep,
            )
            .expect("forged sign");
            let claim_sig = InvitationWireReq::sign_claim(mallory_dev, &forged_inv, mallory.ep);
            let mallory_beacon = node_substrate::DeviceEndpointBeaconV1::sign(
                mallory_dev,
                mallory.ep,
                0,
                Vec::new(),
            )
            .expect("beacon");
            let resp = raw_invitation_rpc(
                mallory.local.raw_net(),
                host.ep,
                &InvitationWireReq {
                    invitation: forged_inv,
                    claimer_user_controls: mallory
                        .local
                        .user_control_records(mallory_dev.user_id())
                        .expect("uc"),
                    claimer_device: mallory_dev.device_ref(),
                    claimer_endpoint: mallory.ep,
                    claimer_beacon: mallory_beacon,
                    claimer_sig: claim_sig,
                },
            )
            .await;
            assert!(
                matches!(resp, InvitationWireResp::Rejected { .. }),
                "forged DomainInvitationV1 signed by non-issuer MUST be rejected (seed={seed})"
            );

            // Attack A2: Even the TRUE targeted user (Alice!) forging a self-signed DomainInvitationV1
            // over her valid `grant_id` + `secret` to escalate `role` or strip expiry MUST be rejected!
            let alice_forged_grant = JoinGrantSpec {
                grant_id: bundle.invitation.grant.grant_id,
                issuer: alice_dev.device_ref(),
                role: GrantableRole::Manager,
                audience: GrantAudience::Targeted(alice_uid),
                expires_at_unix_secs: None,
            };
            let alice_forged_inv = DomainInvitationV1::sign(
                alice_forged_grant,
                dom,
                Some(space),
                bundle.invitation.secret.clone(),
                alice_dev,
                host.ep,
            )
            .expect("alice forged sign");
            let alice_claim_sig =
                InvitationWireReq::sign_claim(alice_dev, &alice_forged_inv, alice.ep);
            let alice_beacon =
                node_substrate::DeviceEndpointBeaconV1::sign(alice_dev, alice.ep, 0, Vec::new())
                    .expect("beacon");
            let alice_forged_resp = raw_invitation_rpc(
                alice.local.raw_net(),
                host.ep,
                &InvitationWireReq {
                    invitation: alice_forged_inv,
                    claimer_user_controls: alice.local.user_control_records(alice_uid).expect("uc"),
                    claimer_device: alice_dev.device_ref(),
                    claimer_endpoint: alice.ep,
                    claimer_beacon: alice_beacon,
                    claimer_sig: alice_claim_sig,
                },
            )
            .await;
            assert!(
                matches!(alice_forged_resp, InvitationWireResp::Rejected { .. }),
                "targeted user forging DomainInvitationV1 spec fields MUST be rejected (seed={seed})"
            );
        }

        // Attack B: Alice sends valid invitation but SPOOFS `claimer_endpoint != inbound.peer`!
        {
            let fake_ep = EndpointId::from_bytes(rng.next_bytes32());
            let spoof_sig = InvitationWireReq::sign_claim(alice_dev, &bundle.invitation, fake_ep);
            let spoof_beacon =
                node_substrate::DeviceEndpointBeaconV1::sign(alice_dev, fake_ep, 0, Vec::new())
                    .expect("beacon");
            let resp = raw_invitation_rpc(
                alice.local.raw_net(),
                host.ep,
                &InvitationWireReq {
                    invitation: bundle.invitation.clone(),
                    claimer_user_controls: alice.local.user_control_records(alice_uid).expect("uc"),
                    claimer_device: alice_dev.device_ref(),
                    claimer_endpoint: fake_ep,
                    claimer_beacon: spoof_beacon,
                    claimer_sig: spoof_sig,
                },
            )
            .await;
            assert!(
                matches!(resp, InvitationWireResp::Rejected { .. }),
                "invitation claim with spoofed claimer_endpoint != inbound.peer MUST be rejected (seed={seed})"
            );
        }

        // Attack C: Foreign-user UserControl smuggling in `claimer_user_controls`!
        {
            let mut smuggled = alice.local.user_control_records(alice_uid).expect("uc");
            smuggled.extend(bob.local.user_control_records(bob_uid).expect("bob uc"));
            let sig = InvitationWireReq::sign_claim(alice_dev, &bundle.invitation, alice.ep);
            let alice_beacon =
                node_substrate::DeviceEndpointBeaconV1::sign(alice_dev, alice.ep, 0, Vec::new())
                    .expect("beacon");
            let resp = raw_invitation_rpc(
                alice.local.raw_net(),
                host.ep,
                &InvitationWireReq {
                    invitation: bundle.invitation.clone(),
                    claimer_user_controls: smuggled,
                    claimer_device: alice_dev.device_ref(),
                    claimer_endpoint: alice.ep,
                    claimer_beacon: alice_beacon,
                    claimer_sig: sig,
                },
            )
            .await;
            assert!(
                matches!(resp, InvitationWireResp::Rejected { .. }),
                "foreign UserControl smuggling MUST be rejected (seed={seed})"
            );
        }

        // Attack D: Exact boundary expiry `now_secs == exp_secs` MUST reject consistently BEFORE reboot!
        {
            let exp_bundle_secs = (env.wall_clock_ms() / 1000) + 10;
            let (_, boundary_bundle) = host
                .fab
                .create_invitation(
                    dom,
                    Some(space),
                    GrantableRole::Viewer,
                    GrantAudience::Targeted(bob_uid),
                    NonZeroU64::new(exp_bundle_secs),
                    None,
                )
                .await
                .expect("boundary invite");
            env.jump_wall_clock_ms(exp_bundle_secs * 1000);
            let snap = bob
                .fab
                .claim_invitation(boundary_bundle)
                .await
                .expect("claim at exact expiry");
            assert_eq!(
                snap.phase,
                InvitationClaimPhase::Rejected,
                "invitation MUST expire consistently at exact boundary now_secs == exp_secs (seed={seed})"
            );
        }

        // Now cold-reboot host BEFORE original Alice grant expires, and verify persisted secret still admits Alice!
        if rng.next_usize(2) == 0 {
            host.cold_reboot(&hub).await;
        }
        let alice_snap = alice
            .fab
            .claim_invitation(bundle.clone())
            .await
            .expect("alice claim");
        assert_eq!(
            alice_snap.phase,
            InvitationClaimPhase::Admitted,
            "persisted targeted invitation must survive host cold reboot (seed={seed})"
        );
        // Replay of exhausted Targeted grant MUST fail!
        let replay_snap = alice
            .fab
            .claim_invitation(bundle)
            .await
            .expect("alice replay");
        assert_eq!(
            replay_snap.phase,
            InvitationClaimPhase::Rejected,
            "exhausted Targeted grant replay must be rejected (seed={seed})"
        );

        // Attack E: Open grant with max_uses = 1 raced by Mallory & Bob -> at most 1 admitted!
        let (_, open_bundle) = host
            .fab
            .create_invitation(
                dom,
                Some(space),
                GrantableRole::Editor,
                GrantAudience::Open {
                    max_uses: NonZeroU32::new(1),
                },
                None,
                None,
            )
            .await
            .expect("open invite");
        let (b_res, m_res) = tokio::join!(
            bob.fab.claim_invitation(open_bundle.clone()),
            mallory.fab.claim_invitation(open_bundle),
        );
        let admitted_count = usize::from(
            b_res
                .as_ref()
                .is_ok_and(|s| s.phase == InvitationClaimPhase::Admitted),
        ) + usize::from(
            m_res
                .as_ref()
                .is_ok_and(|s| s.phase == InvitationClaimPhase::Admitted),
        );
        assert_eq!(
            admitted_count, 1,
            "Open grant with max_uses=1 raced concurrently MUST admit exactly 1 user (seed={seed})"
        );

        // Attack F: Malicious inviter responds with `DomainControl`s belonging to a FOREIGN domain!
        {
            let rogue_ep = EndpointId::from_bytes(rng.next_bytes32());
            let rogue_net = hub.register_endpoint(rogue_ep);
            let rogue_user = UserIdentity::from_seed(rng.next_bytes32());
            let rogue_dev = DeviceIdentity::from_seed(rogue_user.user_id(), rng.next_bytes32());
            let target_dom = AccessDomainId::from_bytes(rng.next_bytes32());
            let foreign_dom = AccessDomainId::from_bytes(rng.next_bytes32());

            // Build a valid DomainControl for `foreign_dom` (NOT `target_dom`!).
            let rogue_node = LocalNode::boot_from_store(
                rogue_dev.clone(),
                hub.register_endpoint(EndpointId::from_bytes(rng.next_bytes32())),
                Arc::new(InMemoryRawStore::new()),
                Arc::new(InMemoryKey::from_seed(rng.next_bytes32())),
                Arc::clone(&env) as Arc<dyn EnvPort>,
            )
            .await
            .expect("rogue node");
            rogue_node
                .apply_user_control(UserControlRecordV1::sign_genesis(
                    &rogue_user,
                    UserControlOp::AuthorizeDevice {
                        device: rogue_dev.device_id(),
                        hpke_pubkey: rogue_dev.hpke_public_key(),
                    },
                ))
                .await
                .expect("rogue uc");
            let rogue_fab = FabricNode::boot(
                Arc::clone(&rogue_node),
                PeerCaps::new(
                    StorageClass::Durable,
                    NonZeroU32::new(256 * 1024).expect("nz"),
                    ProtocolFlags::V1,
                ),
            )
            .await
            .expect("rogue fab");
            rogue_fab
                .create_domain(DomainGenesisSpec {
                    domain: foreign_dom,
                    parent_domain: None,
                    initial_members: BTreeMap::new(),
                })
                .await
                .expect("foreign dom");
            let foreign_ucs = rogue_node
                .user_control_records(rogue_user.user_id())
                .expect("fuc");
            let foreign_dcs = rogue_node.domain_control_records(foreign_dom).expect("fdc");

            let rogue_task = tokio::spawn(async move {
                if let Some(conn) = rogue_net.accept_connection().await
                    && let Some(stream) = conn.accept_bi().await
                {
                    let _ = stream.recv_frame().await; // preamble
                    let _ = stream.recv_frame().await; // request
                    let resp = InvitationWireResp::Admitted {
                        member_user_controls: foreign_ucs,
                        member_endpoint_beacons: Vec::new(),
                        domain_controls: foreign_dcs,
                        phase_secrets: BTreeMap::new(),
                        has_more: false,
                    };
                    let _ = stream
                        .send_frame(Bytes::from(resp.to_canonical_bytes()))
                        .await;
                    stream.close().await;
                    conn.close().await;
                }
            });

            let bait_grant = JoinGrantSpec {
                grant_id: InvitationId::from_bytes(rng.next_bytes32()),
                issuer: rogue_dev.device_ref(),
                role: GrantableRole::Editor,
                audience: GrantAudience::Open { max_uses: None },
                expires_at_unix_secs: None,
            };
            let bait_inv = DomainInvitationV1::sign(
                bait_grant,
                target_dom,
                None,
                CeremonySecret::from_bytes(rng.next_bytes32()),
                &rogue_dev,
                rogue_ep,
            )
            .expect("bait inv");
            let bait_bundle = InvitationBundleV1 {
                invitation: bait_inv,
                entrypoints: vec![InvitationEntrypoint {
                    endpoint: rogue_ep,
                    addrs: Vec::new(),
                }],
                hint_space_name: None,
                blind_anchors: Vec::new(),
            };

            let claim_res = alice.fab.claim_invitation(bait_bundle).await;
            rogue_task.abort();
            assert!(
                claim_res.is_err()
                    || claim_res
                        .as_ref()
                        .is_ok_and(|s| s.phase != InvitationClaimPhase::Admitted),
                "malicious inviter smuggling foreign domain controls MUST NOT result in Admitted (seed={seed})"
            );
            assert!(
                alice.local.domain_state(foreign_dom).expect("ds").is_none(),
                "malicious inviter MUST NOT pollute claimer LocalNode with foreign domain (seed={seed})"
            );
        }

        host.shutdown();
        alice.shutdown();
        mallory.shutdown();
        bob.shutdown();
    }
}

#[tokio::test]
async fn recovery_ceremony_single_use_replay_existing_identity_and_malicious_helper_fuzz() {
    for seed in 1u64..=10 {
        let mut rng = XorShift64::new(seed * 0xDEAD_BEEF + 31);
        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(seed * 521, 1_740_000_000_000));

        let user_seed = rng.next_bytes32();
        let helper = NodeRig::boot_initialized(
            &hub,
            &env,
            user_seed,
            rng.next_bytes32(),
            rng.next_bytes32(),
            rng.next_bytes32(),
        )
        .await;
        let user_ident = helper.user.as_ref().expect("user").clone();

        let root_dom = AccessDomainId::from_bytes(rng.next_bytes32());
        let child_dom = AccessDomainId::from_bytes(rng.next_bytes32());
        helper
            .fab
            .create_domain(DomainGenesisSpec {
                domain: root_dom,
                parent_domain: None,
                initial_members: BTreeMap::new(),
            })
            .await
            .expect("root");
        helper
            .fab
            .create_domain(DomainGenesisSpec {
                domain: child_dom,
                parent_domain: Some(root_dom),
                initial_members: BTreeMap::new(),
            })
            .await
            .expect("child");

        // 1. Already-initialized caller calling `recover_identity_from_peer` MUST fail locally
        // BEFORE consuming the helper's single-use assist secret or mutating helper UserControl!
        {
            let assist = helper
                .fab
                .create_recovery_assist_bundle()
                .await
                .expect("assist");
            let already_init = NodeRig::boot_initialized(
                &hub,
                &env,
                rng.next_bytes32(),
                rng.next_bytes32(),
                rng.next_bytes32(),
                rng.next_bytes32(),
            )
            .await;
            let uc_before = helper
                .local
                .user_control_records(user_ident.user_id())
                .expect("uc")
                .len();
            assert!(
                already_init
                    .fab
                    .recover_identity_from_peer(user_ident.clone(), assist.clone())
                    .await
                    .is_err(),
                "already-initialized node must refuse recover_identity_from_peer"
            );
            let uc_after = helper
                .local
                .user_control_records(user_ident.user_id())
                .expect("uc")
                .len();
            assert_eq!(
                uc_before, uc_after,
                "failed recover_identity_from_peer on already-initialized node MUST NOT mutate helper UserControl (seed={seed})"
            );

            // The SAME single-use assist secret MUST still work for a genuinely fresh uninitialized device!
            let fresh =
                NodeRig::boot_uninitialized(&hub, &env, rng.next_bytes32(), rng.next_bytes32())
                    .await;
            let recovered_dev = fresh
                .fab
                .recover_identity_from_peer(user_ident.clone(), assist.clone())
                .await
                .expect("fresh device must still succeed with unconsumed assist secret");
            assert_eq!(recovered_dev.user, user_ident.user_id());
            let fresh_doms: BTreeSet<AccessDomainId> = fresh
                .local
                .list_domains()
                .expect("doms")
                .into_iter()
                .collect();
            assert!(fresh_doms.contains(&root_dom));
            assert!(fresh_doms.contains(&child_dom));

            // Replaying the now-consumed assist secret on a second fresh device MUST fail!
            let fresh2 =
                NodeRig::boot_uninitialized(&hub, &env, rng.next_bytes32(), rng.next_bytes32())
                    .await;
            assert!(
                fresh2
                    .fab
                    .recover_identity_from_peer(user_ident.clone(), assist)
                    .await
                    .is_err(),
                "consumed recovery assist secret replay MUST fail (seed={seed})"
            );

            already_init.shutdown();
            fresh.shutdown();
            fresh2.shutdown();
        }

        // 2. Concurrent recovery race on ONE single-use assist secret -> AT MOST ONE succeeds!
        {
            let assist = helper
                .fab
                .create_recovery_assist_bundle()
                .await
                .expect("assist2");
            let dev_a =
                NodeRig::boot_uninitialized(&hub, &env, rng.next_bytes32(), rng.next_bytes32())
                    .await;
            let dev_b =
                NodeRig::boot_uninitialized(&hub, &env, rng.next_bytes32(), rng.next_bytes32())
                    .await;
            let (ra, rb) = tokio::join!(
                dev_a
                    .fab
                    .recover_identity_from_peer(user_ident.clone(), assist.clone()),
                dev_b
                    .fab
                    .recover_identity_from_peer(user_ident.clone(), assist),
            );
            let ok_count = usize::from(ra.is_ok()) + usize::from(rb.is_ok());
            assert_eq!(
                ok_count, 1,
                "single-use recovery assist secret raced concurrently MUST admit exactly 1 device (seed={seed})"
            );
            dev_a.shutdown();
            dev_b.shutdown();
        }

        // 3. Expired recovery assist secret MUST fail!
        {
            let assist = helper
                .fab
                .create_recovery_assist_bundle()
                .await
                .expect("assist3");
            env.advance_ms(60 * 60 * 1000 + 1);
            let fresh =
                NodeRig::boot_uninitialized(&hub, &env, rng.next_bytes32(), rng.next_bytes32())
                    .await;
            assert!(
                fresh
                    .fab
                    .recover_identity_from_peer(user_ident.clone(), assist)
                    .await
                    .is_err(),
                "expired recovery assist secret MUST fail (seed={seed})"
            );
            fresh.shutdown();
        }

        // 4. Malicious recovery helper returning another user's UserControl chain -> client aborts BEFORE signing!
        {
            let evil_ep = EndpointId::from_bytes(rng.next_bytes32());
            let evil_net = hub.register_endpoint(evil_ep);
            let victim_user = UserIdentity::from_seed(rng.next_bytes32());
            let victim_dev = DeviceIdentity::from_seed(victim_user.user_id(), rng.next_bytes32());
            let bogus_uc = UserControlRecordV1::sign_genesis(
                &victim_user,
                UserControlOp::AuthorizeDevice {
                    device: victim_dev.device_id(),
                    hpke_pubkey: victim_dev.hpke_public_key(),
                },
            );
            let evil_task = tokio::spawn(async move {
                if let Some(conn) = evil_net.accept_connection().await
                    && let Some(stream) = conn.accept_bi().await
                {
                    let _ = stream.recv_frame().await; // preamble
                    let _ = stream.recv_frame().await; // Start
                    let ch = RecoveryWireResp::Challenge {
                        nonce: [0xAB; 32],
                        existing_user_controls: vec![bogus_uc],
                    };
                    let _ = stream
                        .send_frame(Bytes::from(ch.to_canonical_bytes()))
                        .await;
                    // Client MUST abort before sending Prove!
                    let next = stream.recv_frame().await.ok().flatten();
                    assert!(
                        next.is_none(),
                        "client must NOT send root-signed Prove after bogus Challenge"
                    );
                    stream.close().await;
                    conn.close().await;
                }
            });

            let fresh =
                NodeRig::boot_uninitialized(&hub, &env, rng.next_bytes32(), rng.next_bytes32())
                    .await;
            let evil_assist = RecoveryAssistBundleV1 {
                endpoint: evil_ep,
                addrs: Vec::new(),
                assist_secret: CeremonySecret::from_bytes(rng.next_bytes32()),
            };
            assert!(
                fresh
                    .fab
                    .recover_identity_from_peer(user_ident.clone(), evil_assist)
                    .await
                    .is_err()
            );
            evil_task.abort();
            fresh.shutdown();
        }

        // 5. Raw wire forgery: wrong user, wrong nonce, foreign control smuggling in Prove -> rejected!
        {
            let assist = helper
                .fab
                .create_recovery_assist_bundle()
                .await
                .expect("assist5");
            let attacker_net = hub.register_endpoint(EndpointId::from_bytes(rng.next_bytes32()));
            let conn = attacker_net
                .connect(
                    helper.ep,
                    AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn"),
                )
                .await
                .expect("connect");
            let stream = conn.open_bi().await.expect("open");
            stream
                .send_frame(Bytes::from(
                    ConnectionPreambleV1::Ceremony(CeremonyKindV1::Recovery).to_canonical_bytes(),
                ))
                .await
                .expect("send preamble");
            let start = RecoveryWireReq::Start {
                user: user_ident.user_id(),
                assist_secret: assist.assist_secret.clone(),
            };
            stream
                .send_frame(Bytes::from(start.to_canonical_bytes()))
                .await
                .expect("send start");
            let ch_raw = stream
                .recv_frame()
                .await
                .expect("recv ch")
                .expect("some ch");
            let RecoveryWireResp::Challenge { nonce, .. } =
                RecoveryWireResp::from_canonical_bytes(&ch_raw).expect("dec ch")
            else {
                panic!("expected Challenge");
            };
            let foreign_user = UserIdentity::from_seed(rng.next_bytes32());
            let foreign_dev = DeviceIdentity::from_seed(foreign_user.user_id(), rng.next_bytes32());
            let foreign_uc = UserControlRecordV1::sign_genesis(
                &foreign_user,
                UserControlOp::AuthorizeDevice {
                    device: foreign_dev.device_id(),
                    hpke_pubkey: foreign_dev.hpke_public_key(),
                },
            );
            let foreign_beacon = node_substrate::DeviceEndpointBeaconV1::sign(
                &foreign_dev,
                EndpointId::from_bytes(rng.next_bytes32()),
                0,
                Vec::new(),
            )
            .expect("beacon");
            let sig = RecoveryWireReq::sign_challenge(&user_ident, &nonce);
            let prove = RecoveryWireReq::Prove {
                user: user_ident.user_id(),
                nonce,
                root_signature: sig,
                new_controls: vec![foreign_uc],
                new_beacon: Box::new(foreign_beacon),
            };
            stream
                .send_frame(Bytes::from(prove.to_canonical_bytes()))
                .await
                .expect("send prove");
            let resp_raw = stream
                .recv_frame()
                .await
                .expect("recv resp")
                .expect("some resp");
            stream.close().await;
            assert!(matches!(
                RecoveryWireResp::from_canonical_bytes(&resp_raw).expect("dec"),
                RecoveryWireResp::Rejected { .. }
            ));
        }

        helper.shutdown();
    }
}
