//! Unified self-certifying `BlindDrop` & Offline Invitation end-to-end simulation suite.
//!
//! Covers:
//! 1. Single-user two-device staggered offline sync via a Space-blind anchor.
//! 2. Two-user staggered offline sync + kick/mandatory-rotation instant cryptographic revocation.
//! 3. Asynchronous offline invitation loop across invitee & inviter reboots + multi-use isolation.
//! 4. Anchor `Active -> Draining -> Off` lifecycle transitions (read-only drain preserves queued items).
//! 5. First-write PoW enforcement, per-mailbox FIFO ring eviction, and global LRU flood resistance.
//! 6. Self-certifying `mailbox_id` binding and subscribe challenge signature verification.
//! 7. Equal-peer Blind Kademlia DHT discovery, static PoW & routing-table reboot persistence,
//!    fail-closed corrupt KV boot, staggered offline sync, TOFU key-pinning anti-griefing, and
//!    genuine `Draining` propagation.
//! 8. S/Kademlia `/24` IPv4, IPv4-mapped IPv6, and `/48` IPv6 anti-eclipse subnet caps over
//!    observed `RawConnection::remote_ip()`.
//! 9. Strict DHT server vs client-only role separation (`Ephemeral`, `Off`, `Draining` never enter
//!    remote routing tables while succeeding at iterative `FIND_NODE` & BlindDrop delivery).
//! 10. 24-node sparse topology iterative `FIND_NODE` (`alpha = 3`) convergence, custodian churn
//!     resilience, and end-to-end offline delivery & offline invitation without static anchors.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use node_substrate::hal::{KvNamespace, KvWriteOp, RawNetPort, RawStorePort};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, BaseWritePolicy, BoundedCanonicalSet, DagPolicy, DeviceIdentity,
    DomainControlOp, Ed25519PublicKey, Encoder, EndpointId, GcStepOutcome, GrantAudience,
    GrantableRole, HalError, InlinePayload, LocalNode, NodeError, ObjectFlags, ObjectGenesisV1,
    RecordPayloadV1, Role, SchemaVersion, SigningKeyPair, SpaceId, TypeId, UserControlOp,
    UserControlRecordV1, UserIdentity, WireValue, WritePolicy,
};
use peer_fabric::{
    AppendRecordRequest, BlindCipherEnvelopeV1, BlindDhtNodeCardV1, BlindDropCustodianMode,
    BlindDropStreamKind, BlindMailboxKeys, BlindPayloadV1, ConnectionPreambleV1,
    DEFAULT_BLIND_POW_DIFFICULTY_BITS, DEFAULT_DHT_ID_POW_BITS, DhtFindNodeReq, DhtFindNodeResp,
    DhtNodeId, DhtPingReq, DhtPingResp, DomainGenesisSpec, DropBucketId, DropEnvelopeV1,
    DropPutDecision, DropQuotaPolicy, DropTtlMs, FabricCeremonies, FabricDataPlane, FabricError,
    FabricNode, InvitationClaimPhase, MAX_CONTACTS_PER_SUBNET_GLOBAL,
    MAX_CONTACTS_PER_SUBNET_PER_BUCKET, MAX_UNVERIFIED_SUBNET_PER_BUCKET, PeerCaps, ProtocolFlags,
    SPACEKERNEL_ALPN, StorageClass, derive_domain_blind_mailbox,
    derive_invite_claim_mailbox_writer, solve_dht_id_pow, solve_first_write_pow, verify_dht_id_pow,
    verify_first_write_pow,
};

struct BlindNode {
    user: UserIdentity,
    device: DeviceIdentity,
    endpoint: EndpointId,
    store: InMemoryRawStore,
    key_seed: [u8; 32],
    local: Arc<LocalNode>,
    fabric: Arc<FabricNode>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for BlindNode {
    fn drop(&mut self) {
        for h in &self.tasks {
            h.abort();
        }
    }
}

impl BlindNode {
    async fn boot(
        hub: &InMemoryNetHub,
        user: UserIdentity,
        dev_seed: u8,
        endpoint_tag: u8,
        storage_class: StorageClass,
        env: Arc<DeterministicEnv>,
        authorize_self_genesis: bool,
    ) -> Self {
        let device = DeviceIdentity::from_seed(user.user_id(), [dev_seed; 32]);
        let endpoint = EndpointId::from_bytes([endpoint_tag; 32]);
        let store = InMemoryRawStore::new();
        let key_seed = [endpoint_tag.wrapping_add(90); 32];
        let local = LocalNode::boot_from_store(
            device.clone(),
            hub.register_endpoint(endpoint),
            Arc::new(store.clone()),
            Arc::new(InMemoryKey::from_seed(key_seed)),
            Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("boot local");
        if authorize_self_genesis {
            let uc = UserControlRecordV1::sign_genesis(
                &user,
                UserControlOp::AuthorizeDevice {
                    device: device.device_id(),
                    hpke_pubkey: device.hpke_public_key(),
                },
            );
            local.apply_user_control(uc).await.expect("auth own device");
        }
        let fabric = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                storage_class,
                NonZeroU32::new(64 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("boot fabric");
        let tasks = fabric.spawn_handlers();
        Self {
            user,
            device,
            endpoint,
            store,
            key_seed,
            local,
            fabric,
            tasks,
        }
    }

    async fn reboot(
        &self,
        hub: &InMemoryNetHub,
        storage_class: StorageClass,
        env: Arc<DeterministicEnv>,
    ) -> Self {
        let recovered = self.store.crash_and_recover();
        let local = LocalNode::boot_from_store(
            self.device.clone(),
            hub.register_endpoint(self.endpoint),
            Arc::new(recovered.clone()),
            Arc::new(InMemoryKey::from_seed(self.key_seed)),
            Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("reboot local");
        let fabric = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                storage_class,
                NonZeroU32::new(64 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("reboot fabric");
        let tasks = fabric.spawn_handlers();
        Self {
            user: self.user.clone(),
            device: self.device.clone(),
            endpoint: self.endpoint,
            store: recovered,
            key_seed: self.key_seed,
            local,
            fabric,
            tasks,
        }
    }

    fn shutdown(&mut self) {
        for h in self.tasks.drain(..) {
            h.abort();
        }
    }
}

async fn exchange_user_controls(nodes: &[&BlindNode]) {
    for src in nodes {
        let ucs = src.local.all_user_controls().expect("ucs");
        for dst in nodes {
            for uc in &ucs {
                dst.local
                    .apply_user_control(uc.clone())
                    .await
                    .expect("apply uc");
            }
        }
    }
}

async fn share_domain(owner: &BlindNode, peers: &[&BlindNode], domain: AccessDomainId) {
    let dom = owner
        .local
        .domain_state(domain)
        .expect("dom")
        .expect("exists");
    for peer in peers {
        for dc in dom.control_records_topo() {
            peer.local
                .apply_domain_control(dc.clone())
                .await
                .expect("apply dc");
            let cid = dc.control_id();
            if let Some(sec) = owner.local.domain_phase_secret(domain, cid).expect("sec") {
                peer.local
                    .register_phase_secret(domain, cid, sec)
                    .await
                    .expect("reg sec");
            }
        }
        peer.fabric.join_domain_topic(domain).await.expect("join");
    }
}

async fn wait_for<F, Fut>(mut cond: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..80 {
        if cond().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    false
}

/// 1. Single-user two-device staggered offline sync via a completely Space-blind anchor.
#[tokio::test]
async fn single_user_two_device_staggered_offline_sync_via_blind_anchor() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4001, 1_760_000_000_000));

    let alice_user = UserIdentity::from_seed([10; 32]);
    let mut dev_a = BlindNode::boot(
        &hub,
        alice_user.clone(),
        11,
        11,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let dev_b = BlindNode::boot(
        &hub,
        alice_user.clone(),
        12,
        12,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;
    let anchor = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([99; 32]),
        99,
        99,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;

    // Authorize Device B under Alice's UserControl chain (anchor receives NOTHING about Alice!).
    let auth_a = dev_a
        .local
        .user_control_records(alice_user.user_id())
        .expect("ucs");
    let auth_b = UserControlRecordV1::sign_next(
        &alice_user,
        &auth_a[0],
        UserControlOp::AuthorizeDevice {
            device: dev_b.device.device_id(),
            hpke_pubkey: dev_b.device.hpke_public_key(),
        },
    );
    dev_a
        .local
        .apply_user_control(auth_b)
        .await
        .expect("apply b on a");
    exchange_user_controls(&[&dev_a, &dev_b]).await;

    let personal_domain = AccessDomainId::from_bytes([0xA1; 32]);
    dev_a
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: personal_domain,
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create personal space");
    share_domain(&dev_a, &[&dev_b], personal_domain).await;

    // Configure the completely unrelated blind anchor on both devices.
    dev_a.fabric.set_blind_anchors([anchor.endpoint]);
    dev_b.fabric.set_blind_anchors([anchor.endpoint]);

    // Device B goes completely offline.
    hub.set_partition(dev_a.endpoint, dev_b.endpoint, true);
    hub.set_partition(anchor.endpoint, dev_b.endpoint, true);

    // Device A writes a new object & append record while B is offline.
    let p1 = RecordPayloadV1::Inline(InlinePayload::from_slice(b"note-v1").expect("in"));
    let (oid, rec1_id) = dev_a
        .fabric
        .create_object(
            personal_domain,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.note@1").expect("t"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(8).expect("dag"),
                flags: ObjectFlags::NONE,
                creator_user: alice_user.user_id(),
                creation_nonce: [0x11; 32],
                initial_content_root: Some(p1.content_root()),
            },
            Some(p1),
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("create object");
    let rec2_id = dev_a
        .fabric
        .append_record(AppendRecordRequest {
            domain: personal_domain,
            object: oid,
            parents: BoundedCanonicalSet::singleton(rec1_id).expect("p"),
            subkey: None,
            payload: RecordPayloadV1::Inline(
                InlinePayload::from_slice(b"written-while-dev-b-offline").expect("in"),
            ),
            retained_refs: BoundedCanonicalSet::empty(),
        })
        .await
        .expect("append");

    // Let Device A's automatic BlindDrop replication settle on the blind anchor.
    let head = dev_a
        .local
        .domain_state(personal_domain)
        .expect("st")
        .expect("ex")
        .head();
    let sec = dev_a
        .local
        .domain_phase_secret(personal_domain, head)
        .expect("sec")
        .expect("ex");
    let mailbox_id = derive_domain_blind_mailbox(personal_domain, &sec).mailbox_id;
    assert!(
        wait_for(|| async { anchor.fabric.custodian_stored_count(mailbox_id) >= 2 }).await,
        "Device A must automatically replicate committed records to configured blind anchor"
    );

    // Verify anchor blindness: anchor has ZERO knowledge of Alice or her Personal Space!
    assert!(
        anchor
            .local
            .domain_state(personal_domain)
            .expect("dom")
            .is_none()
    );
    assert!(
        anchor
            .local
            .user_control_records(alice_user.user_id())
            .expect("ucs")
            .is_empty()
    );

    // Device A shuts down and goes offline completely!
    hub.set_partition(dev_a.endpoint, anchor.endpoint, true);
    dev_a.shutdown();

    // Device B comes online (can ONLY reach blind anchor; Device A is dead!)
    hub.set_partition(anchor.endpoint, dev_b.endpoint, false);
    dev_b.fabric.run_drop_maintenance_tick().await;

    let delivered = wait_for(|| async {
        dev_b
            .local
            .get_record_async(personal_domain, rec2_id)
            .await
            .ok()
            .flatten()
            .is_some()
    })
    .await;
    assert!(
        delivered,
        "Device B MUST recover Device A's offline records via Space-blind anchor while Device A is offline"
    );
}

/// 2. Two-user staggered offline sync + member removal instant cryptographic revocation.
#[tokio::test]
async fn two_user_staggered_offline_sync_and_kick_rotation_instant_revocation() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4002, 1_760_000_000_000));

    let mut alice = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([21; 32]),
        21,
        21,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let bob = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([22; 32]),
        22,
        22,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let mallory = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([23; 32]),
        23,
        23,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let anchor = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([98; 32]),
        98,
        98,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;

    // Only Space members exchange UserControls; blind anchor knows NONE of them!
    exchange_user_controls(&[&alice, &bob, &mallory]).await;

    let space_domain = AccessDomainId::from_bytes([0xB2; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: space_domain,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (bob.user.user_id(), GrantableRole::Editor),
                (mallory.user.user_id(), GrantableRole::Editor),
            ]),
        })
        .await
        .expect("create space");
    share_domain(&alice, &[&bob, &mallory], space_domain).await;

    alice.fabric.set_blind_anchors([anchor.endpoint]);
    bob.fabric.set_blind_anchors([anchor.endpoint]);
    mallory.fabric.set_blind_anchors([anchor.endpoint]);

    // Both Bob and Mallory go offline.
    for other in [&bob, &mallory] {
        hub.set_partition(alice.endpoint, other.endpoint, true);
        hub.set_partition(anchor.endpoint, other.endpoint, true);
    }
    hub.set_partition(bob.endpoint, mallory.endpoint, true);

    // Alice removes Mallory -> mandatory phase rotation -> automatically fans out PhaseSecretUpdate
    // to Bob's OLD-phase user inbox on anchor (and NOT to Mallory!).
    let initial_head = alice
        .local
        .domain_state(space_domain)
        .expect("dom")
        .expect("exists")
        .head();
    let initial_secret = alice
        .local
        .domain_phase_secret(space_domain, initial_head)
        .expect("sec")
        .expect("initial secret exists");
    let bob_old_inbox =
        peer_fabric::derive_user_drop_bucket(space_domain, &initial_secret, bob.user.user_id());
    let rotated_head = alice
        .fabric
        .apply_domain_control(
            space_domain,
            DomainControlOp::RemoveMember {
                user: mallory.user.user_id(),
            },
        )
        .await
        .expect("remove mallory");

    // Alice writes a post-revocation secret record under the rotated phase.
    let secret_payload =
        RecordPayloadV1::Inline(InlinePayload::from_slice(b"post-kick-secret").expect("in"));
    let (_, post_kick_rid) = alice
        .fabric
        .create_object(
            space_domain,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.note@1").expect("t"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(8).expect("dag"),
                flags: ObjectFlags::NONE,
                creator_user: alice.user.user_id(),
                creation_nonce: [0x22; 32],
                initial_content_root: Some(secret_payload.content_root()),
            },
            Some(secret_payload),
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("create post-kick obj");

    let rotated_secret = alice
        .local
        .domain_phase_secret(space_domain, rotated_head)
        .expect("sec")
        .expect("rotated secret exists");
    let rotated_mailbox = derive_domain_blind_mailbox(space_domain, &rotated_secret);
    assert!(
        wait_for(|| async {
            anchor
                .fabric
                .custodian_stored_count(rotated_mailbox.mailbox_id)
                >= 1
                && anchor.fabric.custodian_stored_count(bob_old_inbox) >= 1
        })
        .await,
        "Post-revocation record and PhaseSecretUpdate must replicate to blind mailboxes"
    );

    // Alice shuts down completely!
    hub.set_partition(alice.endpoint, anchor.endpoint, true);
    alice.shutdown();

    // Anchor still has zero Space knowledge.
    assert!(
        anchor
            .local
            .domain_state(space_domain)
            .expect("dom")
            .is_none()
    );

    // Bob wakes up (only blind anchor is online!) -> receives PhaseSecretUpdate on old user inbox,
    // migrates to rotated mailbox, and decrypts post_kick_rid!
    hub.set_partition(anchor.endpoint, bob.endpoint, false);
    bob.fabric.run_drop_maintenance_tick().await;
    assert!(
        wait_for(|| async {
            bob.local
                .domain_phase_secret(space_domain, rotated_head)
                .ok()
                .flatten()
                .is_some()
        })
        .await,
        "Offline Bob MUST receive rotated PhaseSecretUpdate via old-phase user inbox on blind anchor"
    );
    // Re-run maintenance tick (or wait for auto-reconcile) to pull post-revocation record from new mailbox!
    bob.fabric.run_drop_maintenance_tick().await;
    assert!(
        wait_for(|| async {
            bob.local
                .get_record_async(space_domain, post_kick_rid)
                .await
                .ok()
                .flatten()
                .is_some()
        })
        .await,
        "Offline Bob MUST migrate to rotated mailbox and receive post-revocation record while Alice is offline"
    );

    // Mallory wakes up -> receives NOTHING from rotated phase and CANNOT subscribe to rotated mailbox!
    hub.set_partition(anchor.endpoint, mallory.endpoint, false);
    mallory.fabric.run_drop_maintenance_tick().await;
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        mallory
            .local
            .domain_phase_secret(space_domain, rotated_head)
            .expect("sec")
            .is_none(),
        "Revoked Mallory MUST NOT receive rotated PhaseSecret"
    );
    assert!(
        mallory
            .local
            .get_record_async(space_domain, post_kick_rid)
            .await
            .expect("get")
            .is_none(),
        "Revoked Mallory MUST NOT receive post-revocation records"
    );
    let mut forged_rotated = BlindMailboxKeys::from_seeds([0x41; 32], [0x42; 32], [0x43; 32]);
    forged_rotated.mailbox_id = rotated_mailbox.mailbox_id;
    let forged_sub = mallory
        .fabric
        .subscribe_blind_drop(anchor.endpoint, vec![forged_rotated])
        .await;
    assert!(
        matches!(forged_sub, Err(FabricError::Unauthorized)),
        "Revoked Mallory forging a subscription to rotated mailbox MUST fail Unauthorized"
    );
}

/// 3. Asynchronous offline invitation loop across reboots + multi-use invitee isolation.
#[tokio::test]
async fn offline_invitation_async_loop_across_reboots_and_multi_use_isolation() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4003, 1_760_000_000_000));

    let mut alice = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([31; 32]),
        31,
        31,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let mut bob = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([32; 32]),
        32,
        32,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let carol = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([33; 32]),
        33,
        33,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let anchor = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([97; 32]),
        97,
        97,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;

    // Notice: ZERO prior exchange_user_controls between Alice, Bob, Carol, or Anchor!
    let space_domain = AccessDomainId::from_bytes([0xC3; 32]);
    let space_id = SpaceId::from_bytes([0xC3; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: space_domain,
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create space");
    alice.fabric.set_blind_anchors([anchor.endpoint]);

    // Alice issues a multi-use Open invitation (max_uses = 2) with blind anchor embedded.
    let (grant_id, bundle) = alice
        .fabric
        .create_invitation(
            space_domain,
            Some(space_id),
            GrantableRole::Editor,
            GrantAudience::Open {
                max_uses: NonZeroU32::new(2),
            },
            None,
            Some("Offline Space".into()),
        )
        .await
        .expect("create invite");
    assert!(
        bundle.invitation.claim_read_vk.is_some(),
        "Issued invitation MUST bind claim_read_vk"
    );
    assert!(
        bundle
            .blind_anchors
            .iter()
            .any(|ep| ep.endpoint == anchor.endpoint),
        "Invitation bundle MUST include configured blind anchor"
    );

    // Tampering with signed `claim_read_vk` MUST fail signature verification!
    let mut tampered_bundle = bundle.clone();
    tampered_bundle.invitation.claim_read_vk = Some(Ed25519PublicKey::from_bytes([0xEE; 32]));
    assert!(
        tampered_bundle.invitation.verify().is_err(),
        "Tampered claim_read_vk MUST fail DomainInvitationV1::verify()"
    );

    // Alice goes completely offline (even reboots later)!
    hub.set_partition(alice.endpoint, bob.endpoint, true);
    hub.set_partition(alice.endpoint, carol.endpoint, true);
    hub.set_partition(alice.endpoint, anchor.endpoint, true);
    alice.shutdown();

    // Bob claims the invite while Alice is offline -> falls back to BlindDrop!
    let pending = bob
        .fabric
        .claim_invitation(bundle.clone())
        .await
        .expect("offline claim");
    assert_eq!(pending.invitation_id, grant_id);
    assert_eq!(pending.phase, InvitationClaimPhase::PendingHost);

    // Multi-use isolation: Carol holds the EXACT SAME bundle, derives claim writer keys,
    // and MUST NOT be able to subscribe to claim_mailbox to spy on Bob's claim!
    let claim_read_vk = bundle.invitation.claim_read_vk.expect("claim_read_vk");
    let carol_claim_writer = derive_invite_claim_mailbox_writer(
        bundle.invitation.grant.grant_id,
        &bundle.invitation.secret,
        claim_read_vk,
    );
    assert!(carol_claim_writer.read_sk.is_none());
    assert!(matches!(
        carol
            .fabric
            .subscribe_blind_drop(anchor.endpoint, vec![carol_claim_writer.clone()])
            .await,
        Err(FabricError::Unauthorized)
    ));
    let mut carol_forged_reader = BlindMailboxKeys::from_seeds([0x51; 32], [0x52; 32], [0x53; 32]);
    carol_forged_reader.mailbox_id = carol_claim_writer.mailbox_id;
    carol_forged_reader.write_vk = carol_claim_writer.write_vk;
    assert!(matches!(
        carol
            .fabric
            .subscribe_blind_drop(anchor.endpoint, vec![carol_forged_reader])
            .await,
        Err(FabricError::Unauthorized)
    ));

    // Bob shuts down and reboots while still offline!
    hub.set_partition(bob.endpoint, anchor.endpoint, true);
    bob.shutdown();
    let bob_rebooted = bob
        .reboot(&hub, StorageClass::Durable, Arc::clone(&env))
        .await;
    assert_eq!(
        bob_rebooted
            .fabric
            .list_pending_invitations()
            .await
            .expect("pending")
            .len(),
        1,
        "Rebooted invitee MUST hydrate sealed offline pending invitation"
    );

    // Alice reboots and comes online ONLY with anchor (Bob is still offline!).
    let mut alice_rebooted = alice
        .reboot(&hub, StorageClass::Durable, Arc::clone(&env))
        .await;
    alice_rebooted.fabric.set_blind_anchors([anchor.endpoint]);
    hub.set_partition(alice_rebooted.endpoint, anchor.endpoint, false);
    alice_rebooted.fabric.run_drop_maintenance_tick().await;

    // Wait for Alice to admit Bob on-chain from the claim mailbox & deposit admission reply!
    assert!(
        wait_for(|| async {
            alice_rebooted
                .local
                .effective_role(space_domain, bob.user.user_id())
                .ok()
                .flatten()
                == Some(Role::Editor)
        })
        .await,
        "Rebooted inviter MUST read offline claim from blind anchor and admit invitee on-chain"
    );
    // Give reply drop_put_blind a brief moment to complete on anchor.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // Alice shuts down again!
    hub.set_partition(alice_rebooted.endpoint, anchor.endpoint, true);
    alice_rebooted.shutdown();

    // Rebooted Bob comes online (ONLY anchor reachable; Alice is dead!) -> receives admission reply
    // from one-shot reply_mailbox, joins Space, and clears pending invitation!
    hub.set_partition(bob_rebooted.endpoint, anchor.endpoint, false);
    bob_rebooted.fabric.run_drop_maintenance_tick().await;
    assert!(
        wait_for(|| async {
            bob_rebooted
                .local
                .domain_state(space_domain)
                .ok()
                .flatten()
                .is_some()
                && bob_rebooted
                    .fabric
                    .list_pending_invitations()
                    .await
                    .ok()
                    .is_some_and(|list| list.is_empty())
        })
        .await,
        "Rebooted invitee MUST receive offline admission reply from blind anchor, join Space, and clear pending state"
    );
    assert_eq!(
        bob_rebooted
            .local
            .effective_role(space_domain, bob.user.user_id())
            .expect("role"),
        Some(Role::Editor)
    );
    let bob_head = bob_rebooted
        .local
        .domain_state(space_domain)
        .expect("dom")
        .expect("ex")
        .head();
    assert!(
        bob_rebooted
            .local
            .domain_phase_secret(space_domain, bob_head)
            .expect("sec")
            .is_some(),
        "Admitted invitee MUST have Space phase secret registered"
    );
}

/// 4. Anchor `Active -> Draining -> Off` transitions: Draining rejects new Puts while serving reads.
#[tokio::test]
async fn blind_anchor_draining_mode_and_off_mode_transition() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4004, 1_760_000_000_000));

    let alice = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([41; 32]),
        41,
        41,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let bob = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([42; 32]),
        42,
        42,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let anchor = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([96; 32]),
        96,
        96,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;

    exchange_user_controls(&[&alice, &bob]).await;
    let domain = AccessDomainId::from_bytes([0xD4; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain,
            parent_domain: None,
            initial_members: BTreeMap::from([(bob.user.user_id(), GrantableRole::Editor)]),
        })
        .await
        .expect("create");
    share_domain(&alice, &[&bob], domain).await;
    hub.set_partition(alice.endpoint, bob.endpoint, true);

    let p1 = RecordPayloadV1::Inline(InlinePayload::from_slice(b"before-drain").expect("in"));
    let (_, r1_id) = alice
        .fabric
        .create_object(
            domain,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.note@1").expect("t"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(8).expect("dag"),
                flags: ObjectFlags::NONE,
                creator_user: alice.user.user_id(),
                creation_nonce: [1; 32],
                initial_content_root: Some(p1.content_root()),
            },
            Some(p1),
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("obj1");
    let p2 = RecordPayloadV1::Inline(InlinePayload::from_slice(b"during-drain").expect("in"));
    let (_, r2_id) = alice
        .fabric
        .create_object(
            domain,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.note@1").expect("t"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(8).expect("dag"),
                flags: ObjectFlags::NONE,
                creator_user: alice.user.user_id(),
                creation_nonce: [2; 32],
                initial_content_root: Some(p2.content_root()),
            },
            Some(p2),
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("obj2");

    let head = alice
        .local
        .domain_state(domain)
        .expect("st")
        .expect("ex")
        .head();
    let sec = alice
        .local
        .domain_phase_secret(domain, head)
        .expect("sec")
        .expect("ex");
    let keys = derive_domain_blind_mailbox(domain, &sec);
    let rec1 = alice
        .local
        .get_record_async(domain, r1_id)
        .await
        .expect("r1")
        .expect("ex")
        .0;
    let rec2 = alice
        .local
        .get_record_async(domain, r2_id)
        .await
        .expect("r2")
        .expect("ex")
        .0;

    // 1. Anchor is Active -> Put rec1 succeeds.
    assert_eq!(
        anchor.fabric.blind_drop_custodian_mode(),
        BlindDropCustodianMode::Active
    );
    let put1 = alice
        .fabric
        .drop_put(
            anchor.endpoint,
            &keys,
            DropEnvelopeV1::DomainRecord(rec1),
            DropTtlMs::new(5_000).expect("ttl"),
        )
        .await
        .expect("put1");
    assert!(matches!(put1, DropPutDecision::Accepted { .. }));

    // 2. Toggle offline assist OFF while non-empty -> enters Draining!
    anchor.fabric.apply_blind_drop_assist_policy(false, 512);
    assert_eq!(
        anchor.fabric.blind_drop_custodian_mode(),
        BlindDropCustodianMode::Draining,
        "Turning off a non-empty custodian MUST enter Draining rather than dropping existing items"
    );

    // New Put during Draining MUST be rejected with Draining!
    let put2 = alice
        .fabric
        .drop_put(
            anchor.endpoint,
            &keys,
            DropEnvelopeV1::DomainRecord(rec2.clone()),
            DropTtlMs::new(5_000).expect("ttl"),
        )
        .await
        .expect("put2");
    assert_eq!(put2, DropPutDecision::Draining);

    // Existing items MUST STILL be served to Bob while Draining!
    let sub = bob
        .fabric
        .subscribe_blind_drop(anchor.endpoint, vec![keys.clone()])
        .await
        .expect("bob sub while draining");
    assert!(
        wait_for(|| async {
            bob.local
                .get_record_async(domain, r1_id)
                .await
                .ok()
                .flatten()
                .is_some()
        })
        .await,
        "Draining custodian MUST continue serving existing stored envelopes"
    );
    sub.abort();

    // 3. Expire stored item + sweep -> re-apply policy(false) transitions cleanly to Off!
    env.advance_ms(6_000);
    anchor
        .fabric
        .sweep_expired_drop_items()
        .await
        .expect("sweep");
    anchor.fabric.apply_blind_drop_assist_policy(false, 512);
    assert_eq!(
        anchor.fabric.blind_drop_custodian_mode(),
        BlindDropCustodianMode::Off
    );
    let put_off = alice
        .fabric
        .drop_put(
            anchor.endpoint,
            &keys,
            DropEnvelopeV1::DomainRecord(rec2),
            DropTtlMs::new(5_000).expect("ttl"),
        )
        .await
        .expect("put off");
    assert_eq!(put_off, DropPutDecision::Rejected);
    let sub_off = bob
        .fabric
        .subscribe_blind_drop(anchor.endpoint, vec![keys])
        .await;
    assert!(matches!(sub_off, Err(FabricError::Unauthorized)));
}

/// 5. First-write PoW enforcement, per-mailbox FIFO ring eviction, and global LRU flood resistance.
#[tokio::test]
async fn blind_drop_first_write_pow_fifo_ring_and_global_lru_eviction() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4005, 1_760_000_000_000));

    let alice = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([51; 32]),
        51,
        51,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let anchor = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([95; 32]),
        95,
        95,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;

    let domain = AccessDomainId::from_bytes([0xE5; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain,
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create");
    let mut recs = Vec::new();
    for idx in 0u8..5 {
        let payload = RecordPayloadV1::Inline(
            InlinePayload::new(vec![idx.wrapping_add(1); 1024]).expect("in"),
        );
        let (_, rid) = alice
            .fabric
            .create_object(
                domain,
                ObjectGenesisV1 {
                    type_id: TypeId::new("core.note@1").expect("t"),
                    write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                    dag_policy: DagPolicy::mergeable(8).expect("dag"),
                    flags: ObjectFlags::NONE,
                    creator_user: alice.user.user_id(),
                    creation_nonce: [idx; 32],
                    initial_content_root: Some(payload.content_root()),
                },
                Some(payload),
                BoundedCanonicalSet::empty(),
            )
            .await
            .expect("obj");
        recs.push(
            alice
                .local
                .get_record_async(domain, rid)
                .await
                .expect("r")
                .expect("ex")
                .0,
        );
    }

    let keys_a = BlindMailboxKeys::from_seeds([0xA1; 32], [0xA2; 32], [0xA3; 32]);
    let keys_b = BlindMailboxKeys::from_seeds([0xB1; 32], [0xB2; 32], [0xB3; 32]);
    let keys_c = BlindMailboxKeys::from_seeds([0xC1; 32], [0xC2; 32], [0xC3; 32]);

    // Measure single sealed envelope size so BlindLru bounds are exact.
    let valid_pow_a = solve_first_write_pow(
        keys_a.mailbox_id,
        keys_a.write_vk,
        DEFAULT_BLIND_POW_DIFFICULTY_BITS,
    );
    let sample_env = BlindCipherEnvelopeV1::seal(
        &keys_a,
        &BlindPayloadV1::DropEnvelope(Box::new(DropEnvelopeV1::DomainRecord(recs[0].clone()))),
        valid_pow_a,
    )
    .expect("seal");
    let item_size = sample_env.to_canonical_bytes().len() as u64;

    // Configure BlindLru: per-mailbox cap fits 2 items; global cap fits 3 items across all mailboxes!
    let per_mailbox_cap = item_size * 2 + 128;
    let total_cap = item_size * 3 + 128;
    anchor
        .fabric
        .configure_drop_quota(DropQuotaPolicy::BlindLru {
            max_total_bytes: total_cap,
            max_per_mailbox_bytes: per_mailbox_cap,
            max_envelope_bytes: 4 * 1024 * 1024,
            pow_difficulty_bits: DEFAULT_BLIND_POW_DIFFICULTY_BITS,
        });

    // 1. First-write with INVALID PoW MUST return PowRequired!
    let mut bad_pow = 0u64;
    while verify_first_write_pow(
        keys_a.mailbox_id,
        keys_a.write_vk,
        bad_pow,
        DEFAULT_BLIND_POW_DIFFICULTY_BITS,
    ) {
        bad_pow = bad_pow.saturating_add(1);
    }
    let bad_pow_env = BlindCipherEnvelopeV1::seal(
        &keys_a,
        &BlindPayloadV1::DropEnvelope(Box::new(DropEnvelopeV1::DomainRecord(recs[0].clone()))),
        bad_pow,
    )
    .expect("seal bad pow");
    let (bad_dec, required_bits) = alice
        .fabric
        .drop_put_raw_blind(
            anchor.endpoint,
            bad_pow_env,
            DropTtlMs::new(60_000).expect("t"),
        )
        .await
        .expect("bad pow put");
    assert_eq!(bad_dec, DropPutDecision::Rejected);
    assert_eq!(
        required_bits,
        Some(DEFAULT_BLIND_POW_DIFFICULTY_BITS),
        "First write to an unknown mailbox with bad PoW MUST return PowRequired"
    );

    // 2. Per-mailbox FIFO ring: put 3 items into mailbox A (cap fits 2) -> oldest evicted FIFO!
    for rec in &recs[0..3] {
        let dec = alice
            .fabric
            .drop_put(
                anchor.endpoint,
                &keys_a,
                DropEnvelopeV1::DomainRecord(rec.clone()),
                DropTtlMs::new(60_000).expect("ttl"),
            )
            .await
            .expect("put a");
        assert!(matches!(dec, DropPutDecision::Accepted { .. }));
    }
    assert_eq!(
        anchor.fabric.custodian_stored_count(keys_a.mailbox_id),
        2,
        "Per-mailbox FIFO ring MUST cap mailbox A to 2 items"
    );
    assert!(anchor.fabric.custodian_active_bytes().expect("bytes") <= per_mailbox_cap);

    // GC reclaims the FIFO-evicted item's chunk immediately (zero RetentionPin leaks!).
    let gc1 = anchor.local.step_conservative_gc(1_000).await.expect("gc1");
    assert!(
        matches!(gc1, GcStepOutcome::Complete { ref reclaimable, .. } if reclaimable.len() == 1),
        "FIFO-evicted chunk MUST release its RetentionPin and be reclaimed by GC, got {gc1:?}"
    );

    // 3. Global LRU flood resistance: add items to mailboxes B and C exceeding global cap (3 items).
    env.advance_ms(100);
    let dec_b = alice
        .fabric
        .drop_put(
            anchor.endpoint,
            &keys_b,
            DropEnvelopeV1::DomainRecord(recs[3].clone()),
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("put b");
    assert!(matches!(dec_b, DropPutDecision::Accepted { .. }));
    assert_eq!(anchor.fabric.custodian_stored_count(keys_a.mailbox_id), 2);
    assert_eq!(anchor.fabric.custodian_stored_count(keys_b.mailbox_id), 1);

    env.advance_ms(100);
    let dec_c = alice
        .fabric
        .drop_put(
            anchor.endpoint,
            &keys_c,
            DropEnvelopeV1::DomainRecord(recs[4].clone()),
            DropTtlMs::new(60_000).expect("ttl"),
        )
        .await
        .expect("put c");
    assert!(matches!(dec_c, DropPutDecision::Accepted { .. }));
    assert!(
        anchor.fabric.custodian_active_bytes().expect("bytes") <= total_cap,
        "Global LRU eviction MUST keep total active bytes within global cap"
    );
    // Mailbox A was least-recently-used, so it loses an item while B and C survive.
    assert!(
        anchor.fabric.custodian_stored_count(keys_a.mailbox_id) < 2,
        "Least-recently-used mailbox A must be evicted first under global cap"
    );
    assert_eq!(anchor.fabric.custodian_stored_count(keys_b.mailbox_id), 1);
    assert_eq!(anchor.fabric.custodian_stored_count(keys_c.mailbox_id), 1);

    let gc2 = anchor.local.step_conservative_gc(1_000).await.expect("gc2");
    assert!(
        matches!(gc2, GcStepOutcome::Complete { ref reclaimable, .. } if !reclaimable.is_empty()),
        "Global LRU eviction MUST release RetentionPins cleanly, got {gc2:?}"
    );
}

/// 6. Self-certifying `mailbox_id` binding & subscribe challenge auth verification.
#[tokio::test]
async fn blind_drop_mailbox_id_binding_and_sub_challenge_auth_enforcement() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4006, 1_760_000_000_000));

    let alice = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([61; 32]),
        61,
        61,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let anchor = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([94; 32]),
        94,
        94,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;

    let keys_real = BlindMailboxKeys::from_seeds([0x11; 32], [0x12; 32], [0x13; 32]);
    let keys_other = BlindMailboxKeys::from_seeds([0x21; 32], [0x22; 32], [0x23; 32]);

    let domain = AccessDomainId::from_bytes([0xF6; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain,
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create");
    let (_, rid) = alice
        .fabric
        .create_object(
            domain,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.note@1").expect("t"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(8).expect("dag"),
                flags: ObjectFlags::NONE,
                creator_user: alice.user.user_id(),
                creation_nonce: [9; 32],
                initial_content_root: None,
            },
            None,
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("obj");
    let rec = alice
        .local
        .get_record_async(domain, rid)
        .await
        .expect("r")
        .expect("ex")
        .0;

    // Attacker uses their own write_sk/write_vk and produces a VALID Ed25519 write_sig over
    // victim's `keys_real.mailbox_id` -> ONLY self-certifying mailbox_id binding blocks this!
    let mut attacker_forged_keys = keys_other.clone();
    attacker_forged_keys.mailbox_id = keys_real.mailbox_id;
    let forged_env = BlindCipherEnvelopeV1::seal(
        &attacker_forged_keys,
        &BlindPayloadV1::DropEnvelope(Box::new(DropEnvelopeV1::DomainRecord(rec))),
        solve_first_write_pow(
            attacker_forged_keys.mailbox_id,
            attacker_forged_keys.write_vk,
            DEFAULT_BLIND_POW_DIFFICULTY_BITS,
        ),
    )
    .expect("seal");
    assert!(
        !forged_env.verify_self_certifying(),
        "BlindCipherEnvelopeV1::verify_self_certifying MUST reject mismatched mailbox_id != BLAKE3(write_vk, read_vk)"
    );
    let (dec, _) = alice
        .fabric
        .drop_put_raw_blind(
            anchor.endpoint,
            forged_env,
            DropTtlMs::new(60_000).expect("t"),
        )
        .await
        .expect("forged put");
    assert_eq!(dec, DropPutDecision::Rejected);

    // Valid keys subscribe succeeds; forged keys with wrong read_sk targeting keys_real MUST fail Unauthorized!
    let valid_sub = alice
        .fabric
        .subscribe_blind_drop(anchor.endpoint, vec![keys_real.clone()])
        .await
        .expect("valid sub");
    valid_sub.abort();

    let mut forged_sub_keys = BlindMailboxKeys::from_seeds([0x31; 32], [0x32; 32], [0x33; 32]);
    forged_sub_keys.mailbox_id = keys_real.mailbox_id;
    let forged_sub = alice
        .fabric
        .subscribe_blind_drop(anchor.endpoint, vec![forged_sub_keys])
        .await;
    assert!(
        matches!(forged_sub, Err(FabricError::Unauthorized)),
        "Subscribe with wrong read_sk MUST fail Unauthorized"
    );
}

/// 7. Zero-official-anchor Blind Kademlia DHT discovery across unrelated Spaces, static PoW &
///    routing-table reboot persistence, fail-closed corrupt KV boot, staggered offline sync,
///    anti-PoW bypass, TOFU key-pinning anti-griefing, private `peer_caps` isolation, and genuine
///    `Draining` propagation.
#[tokio::test]
async fn blind_kademlia_dht_discovery_persistence_offline_sync_and_anti_griefing() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4007, 1_760_000_000_000));

    let mut alice = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([71; 32]),
        71,
        71,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let mut bob = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([72; 32]),
        72,
        72,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let mut seed = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([73; 32]),
        73,
        73,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let custodian = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([74; 32]),
        74,
        74,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let private_peer = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([75; 32]),
        75,
        75,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;

    hub.set_endpoint_ip(alice.endpoint, "1.1.10.1".parse().expect("ip"));
    hub.set_endpoint_ip(bob.endpoint, "1.1.11.1".parse().expect("ip"));
    hub.set_endpoint_ip(seed.endpoint, "1.1.12.1".parse().expect("ip"));
    hub.set_endpoint_ip(custodian.endpoint, "1.1.13.1".parse().expect("ip"));
    hub.set_endpoint_ip(private_peer.endpoint, "1.1.14.1".parse().expect("ip"));

    // ZERO `set_blind_anchors` calls anywhere in this test!
    exchange_user_controls(&[&alice, &bob, &private_peer]).await;

    let space1 = AccessDomainId::from_bytes([0xE1; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: space1,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (bob.user.user_id(), GrantableRole::Editor),
                (private_peer.user.user_id(), GrantableRole::Editor),
            ]),
        })
        .await
        .expect("create space1");
    share_domain(&alice, &[&bob, &private_peer], space1).await;

    // Authenticate PeerLink with private_peer so private_peer is in Alice's `peer_caps`.
    alice
        .fabric
        .sync_with_peer(private_peer.endpoint, space1)
        .await
        .expect("sync private peer");

    // 1. Seed & Custodian exchange DHT cards via DhtPing; Alice & Bob ONLY receive Seed's card.
    seed.fabric
        .dht_ping_peer(custodian.endpoint)
        .await
        .expect("seed ping custodian");
    assert!(seed.fabric.dht_routing_table_contains(custodian.endpoint));

    let seed_card = seed
        .fabric
        .build_local_dht_card(false)
        .await
        .expect("seed card");
    let custodian_card = custodian
        .fabric
        .build_local_dht_card(false)
        .await
        .expect("custodian card");
    assert!(
        alice
            .fabric
            .ingest_external_dht_cards(vec![seed_card.clone()])
            .await
            > 0
    );
    assert!(bob.fabric.ingest_external_dht_cards(vec![seed_card]).await > 0);

    // 2. Multi-hop iterative FIND_NODE discovers Custodian strictly through Seed!
    let target_cust = custodian_card.dht_node_id();
    let found_by_alice = alice.fabric.find_closest_dht_nodes(target_cust, 3).await;
    let found_by_bob = bob.fabric.find_closest_dht_nodes(target_cust, 3).await;
    assert!(
        found_by_alice
            .iter()
            .any(|c| c.endpoint == custodian.endpoint),
        "Alice must discover Custodian via iterative FIND_NODE through Seed"
    );
    assert!(
        found_by_bob
            .iter()
            .any(|c| c.endpoint == custodian.endpoint),
        "Bob must discover Custodian via iterative FIND_NODE through Seed"
    );
    assert!(
        !found_by_alice
            .iter()
            .any(|c| c.endpoint == private_peer.endpoint)
            && !alice
                .fabric
                .discover_blind_drop_custodians_cached(
                    DropBucketId::from_bytes(*target_cust.as_bytes()),
                    8,
                )
                .contains(&private_peer.endpoint),
        "Private Space peer_caps MUST NEVER leak into public BlindDrop DHT custodian discovery"
    );

    // 3. Anti-PoW bypass check: valid Ed25519 signature with invalid 16-bit static PoW MUST be rejected!
    let sybil_ep = EndpointId::from_bytes([0xFE; 32]);
    let sybil_signer = SigningKeyPair::from_seed([0xFA; 32]);
    let mut bad_nonce = 0u64;
    while verify_dht_id_pow(sybil_ep, bad_nonce, DEFAULT_DHT_ID_POW_BITS) {
        bad_nonce = bad_nonce.wrapping_add(1);
    }
    let invalid_pow_card = BlindDhtNodeCardV1::sign_with_pow_nonce(
        sybil_ep,
        StorageClass::AlwaysOn,
        BlindDropCustodianMode::Active,
        1,
        vec!["8.8.4.4:4433".to_owned()],
        bad_nonce,
        &sybil_signer,
    );
    assert!(
        !invalid_pow_card.verify(),
        "BlindDhtNodeCardV1::verify MUST reject valid Ed25519 signature with invalid PoW"
    );
    assert_eq!(
        alice
            .fabric
            .ingest_external_dht_cards(vec![invalid_pow_card])
            .await,
        0
    );
    assert!(
        !alice.fabric.dht_routing_table_contains(sybil_ep),
        "DHT routing table MUST reject cards failing S/Kademlia static PoW"
    );

    // 4. Anti-griefing TOFU `card_vk` pinning check: attacker with a DIFFERENT signer tries to
    //    forge a valid-PoW Draining update for `custodian.endpoint` -> MUST be ignored!
    let attacker_signer = SigningKeyPair::from_seed([0xBA; 32]);
    let forged_drain = BlindDhtNodeCardV1::sign_with_pow_nonce(
        custodian.endpoint,
        StorageClass::AlwaysOn,
        BlindDropCustodianMode::Draining,
        999,
        Vec::new(),
        custodian_card.dht_pow_nonce,
        &attacker_signer,
    );
    assert!(forged_drain.verify());
    assert_eq!(
        alice
            .fabric
            .ingest_external_dht_cards(vec![forged_drain])
            .await,
        0
    );
    assert!(
        alice.fabric.dht_routing_table_contains(custodian.endpoint),
        "Pinned card_vk MUST block third-party Draining griefing cards"
    );

    // 5. Seed shuts down permanently; Alice & Bob reboot -> persisted `DhtRoutingTable` AND
    //    persisted static `dht_pow_nonce` survive reboot without Seed or static anchors!
    let alice_id_before_reboot = alice.fabric.local_dht_node_id();
    seed.shutdown();
    hub.set_partition(alice.endpoint, seed.endpoint, true);
    hub.set_partition(bob.endpoint, seed.endpoint, true);
    alice.shutdown();
    bob.shutdown();

    let mut alice_rebooted = alice
        .reboot(&hub, StorageClass::Durable, Arc::clone(&env))
        .await;
    let bob_rebooted = bob
        .reboot(&hub, StorageClass::Durable, Arc::clone(&env))
        .await;
    assert_eq!(
        alice_rebooted.fabric.local_dht_node_id(),
        alice_id_before_reboot,
        "Persisted static dht_pow_nonce must yield identical DhtNodeId across reboots"
    );
    assert!(
        alice_rebooted
            .fabric
            .dht_routing_table_contains(custodian.endpoint)
            && bob_rebooted
                .fabric
                .dht_routing_table_contains(custodian.endpoint),
        "Persisted DhtRoutingTable must survive reboot without Seed or static anchors"
    );

    // 5b. Fail-closed check: corrupt DhtRoutingTable row MUST cause boot to fail with HalError::Corrupt!
    let corrupt_store = alice_rebooted.store.crash_and_recover();
    corrupt_store
        .commit_batch(vec![KvWriteOp::Put {
            ns: KvNamespace::Fabric(8),
            key: vec![0xDD; 32],
            value: bytes::Bytes::from_static(b"not-a-valid-dht-card-cbor"),
        }])
        .await
        .expect("write corrupt row");
    corrupt_store.flush_durable().await.expect("flush corrupt");
    let corrupt_local = LocalNode::boot_from_store(
        alice_rebooted.device.clone(),
        hub.register_endpoint(EndpointId::from_bytes([0xD1; 32])),
        Arc::new(corrupt_store),
        Arc::new(InMemoryKey::from_seed(alice_rebooted.key_seed)),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("local boot");
    let corrupt_boot = FabricNode::boot(
        Arc::clone(&corrupt_local),
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(64 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await;
    assert!(
        matches!(
            corrupt_boot,
            Err(FabricError::Node(NodeError::Hal(HalError::Corrupt(_))))
        ),
        "Corrupt DhtRoutingTable row MUST fail closed on boot"
    );

    // 6. Staggered offline sync strictly through DHT-discovered Custodian (Alice <-> Bob partitioned).
    hub.set_partition(alice_rebooted.endpoint, bob_rebooted.endpoint, true);
    hub.set_partition(alice_rebooted.endpoint, private_peer.endpoint, true);
    hub.set_partition(bob_rebooted.endpoint, private_peer.endpoint, true);
    hub.set_partition(bob_rebooted.endpoint, custodian.endpoint, true);

    let payload = RecordPayloadV1::Inline(
        InlinePayload::new(b"synced-via-blind-kademlia-dht".to_vec()).expect("inline"),
    );
    let (_, rec_id) = alice_rebooted
        .fabric
        .create_object(
            space1,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.note@1").expect("tid"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(8).expect("dag"),
                flags: ObjectFlags::NONE,
                creator_user: alice_rebooted.user.user_id(),
                creation_nonce: [77; 32],
                initial_content_root: Some(payload.content_root()),
            },
            Some(payload),
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("alice write");
    alice_rebooted.fabric.run_drop_maintenance_tick().await;
    let space1_dom = alice_rebooted
        .local
        .domain_state(space1)
        .expect("dom")
        .expect("ex");
    let space1_secret = alice_rebooted
        .local
        .domain_phase_secret(space1, space1_dom.head())
        .expect("sec")
        .expect("some");
    let space1_bucket = derive_domain_blind_mailbox(space1, &space1_secret).mailbox_id;
    assert!(
        wait_for(|| async { custodian.fabric.custodian_stored_count(space1_bucket) > 0 }).await,
        "Alice must auto-replicate Space 1 record to DHT-discovered Custodian"
    );

    // Alice shuts down completely; Bob reconnects ONLY to Custodian and recovers Alice's record!
    hub.set_partition(alice_rebooted.endpoint, custodian.endpoint, true);
    alice_rebooted.shutdown();
    hub.set_partition(bob_rebooted.endpoint, custodian.endpoint, false);
    bob_rebooted.fabric.run_drop_maintenance_tick().await;

    assert!(
        wait_for(|| async {
            bob_rebooted
                .local
                .get_record_async(space1, rec_id)
                .await
                .ok()
                .flatten()
                .is_some()
        })
        .await,
        "Bob must recover Alice's offline record from DHT-discovered Custodian while Alice and Seed are dead"
    );

    // 7. Genuine Draining transition from Custodian (same pinned `card_vk`, higher seq):
    //    when Bob probes Custodian via DhtPing, Custodian returns its signed Draining card
    //    and Bob immediately removes Custodian from active routing table!
    custodian.fabric.apply_blind_drop_assist_policy(false, 512);
    assert_eq!(
        custodian.fabric.blind_drop_custodian_mode(),
        BlindDropCustodianMode::Draining,
        "Custodian with retained items must enter Draining mode rather than immediately dropping cached items"
    );
    let draining_card = bob_rebooted
        .fabric
        .dht_ping_peer(custodian.endpoint)
        .await
        .expect("ping draining custodian")
        .expect("draining responder card");
    assert_eq!(draining_card.mode, BlindDropCustodianMode::Draining);
    assert!(
        !bob_rebooted
            .fabric
            .dht_routing_table_contains(custodian.endpoint),
        "Genuine Draining card signed by pinned card_vk must remove Custodian from Bob's active routing table"
    );
}

/// 8. S/Kademlia `/24` IPv4, IPv4-mapped IPv6 (`::ffff:a.b.c.d`), and `/48` IPv6 anti-eclipse
///    caps enforced live over `InMemoryNetHub::set_endpoint_ip` + `RawConnection::remote_ip()`.
#[tokio::test]
async fn blind_kademlia_dht_subnet_eclipse_caps_over_memory_hal() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4008, 1_760_000_000_000));

    let server = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([0x81; 32]),
        0x81,
        0x81,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    hub.set_endpoint_ip(server.endpoint, "9.9.9.9".parse().expect("ip"));
    let server_card = server
        .fabric
        .build_local_dht_card(true)
        .await
        .expect("server card");
    let server_id = server_card.dht_node_id();

    // A. Per-bucket IPv4 /24 cap (max 2): boot 4 peers whose DhtNodeIds land in server's bucket 255,
    //    assign them IPs in the same `45.33.12.0/24` (including IPv4-mapped `::ffff:45.33.12.x`),
    //    and have each ping `server` live so `server` observes `conn.remote_ip()`.
    let mut same_bucket_peers = Vec::new();
    for tag in 1u8..120u8 {
        let ep = EndpointId::from_bytes([tag; 32]);
        let pow = peer_fabric::solve_dht_id_pow(ep, DEFAULT_DHT_ID_POW_BITS);
        let id = peer_fabric::derive_dht_node_id(ep, pow);
        if server_id.bucket_index(&id) == Some(255) {
            let peer = BlindNode::boot(
                &hub,
                UserIdentity::from_seed([tag; 32]),
                tag,
                tag,
                StorageClass::AlwaysOn,
                Arc::clone(&env),
                true,
            )
            .await;
            same_bucket_peers.push(peer);
            if same_bucket_peers.len() == 4 {
                break;
            }
        }
    }
    assert_eq!(same_bucket_peers.len(), 4);

    let ips_v4: [IpAddr; 4] = [
        "45.33.12.10".parse().expect("v4"),
        "45.33.12.20".parse().expect("v4"),
        "::ffff:45.33.12.30".parse().expect("mapped v4"),
        "45.33.12.40".parse().expect("v4"),
    ];
    for (peer, ip) in same_bucket_peers.iter().zip(ips_v4) {
        hub.set_endpoint_ip(peer.endpoint, ip);
        let _ = peer
            .fabric
            .dht_ping_peer(server.endpoint)
            .await
            .expect("live dht ping");
    }
    let admitted_v4 = same_bucket_peers
        .iter()
        .filter(|p| server.fabric.dht_routing_table_contains(p.endpoint))
        .count();
    assert_eq!(
        admitted_v4, MAX_CONTACTS_PER_SUBNET_PER_BUCKET,
        "Server must admit at most 2 peers per /24 per k-bucket via observed remote_ip()"
    );

    // B. Per-bucket IPv6 /48 cap (max 2) over live connections.
    let mut same_bucket_v6_peers = Vec::new();
    for tag in 121u8..250u8 {
        let ep = EndpointId::from_bytes([tag; 32]);
        let pow = peer_fabric::solve_dht_id_pow(ep, DEFAULT_DHT_ID_POW_BITS);
        let id = peer_fabric::derive_dht_node_id(ep, pow);
        if server_id.bucket_index(&id) == Some(255) {
            let peer = BlindNode::boot(
                &hub,
                UserIdentity::from_seed([tag; 32]),
                tag,
                tag,
                StorageClass::AlwaysOn,
                Arc::clone(&env),
                true,
            )
            .await;
            same_bucket_v6_peers.push(peer);
            if same_bucket_v6_peers.len() == 3 {
                break;
            }
        }
    }
    assert_eq!(same_bucket_v6_peers.len(), 3);
    let ips_v6: [IpAddr; 3] = [
        "2606:4700:4700:1::1".parse().expect("v6"),
        "2606:4700:4700:2::1".parse().expect("v6"),
        "2606:4700:4700:3::1".parse().expect("v6"),
    ];
    for (peer, ip) in same_bucket_v6_peers.iter().zip(ips_v6) {
        hub.set_endpoint_ip(peer.endpoint, ip);
        let _ = peer
            .fabric
            .dht_ping_peer(server.endpoint)
            .await
            .expect("live v6 dht ping");
    }
    let admitted_v6 = same_bucket_v6_peers
        .iter()
        .filter(|p| server.fabric.dht_routing_table_contains(p.endpoint))
        .count();
    assert_eq!(
        admitted_v6, MAX_CONTACTS_PER_SUBNET_PER_BUCKET,
        "Server must admit at most 2 peers per /48 IPv6 per k-bucket via observed remote_ip()"
    );

    // C. Global /24 cap (max 8) across ALL buckets via live DhtPing!
    let mut same_global_subnet_peers = Vec::new();
    for idx in 1u8..=40u8 {
        let mut raw = [0u8; 32];
        raw[0] = idx;
        raw[1] = 0x55;
        let ep = EndpointId::from_bytes(raw);
        let device = DeviceIdentity::from_seed(UserIdentity::from_seed(raw).user_id(), raw);
        let store = InMemoryRawStore::new();
        let local = LocalNode::boot_from_store(
            device.clone(),
            hub.register_endpoint(ep),
            Arc::new(store),
            Arc::new(InMemoryKey::from_seed(raw)),
            Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("local");
        let user = UserIdentity::from_seed(raw);
        let uc = UserControlRecordV1::sign_genesis(
            &user,
            UserControlOp::AuthorizeDevice {
                device: device.device_id(),
                hpke_pubkey: device.hpke_public_key(),
            },
        );
        local.apply_user_control(uc).await.expect("uc");
        let fabric = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                StorageClass::AlwaysOn,
                NonZeroU32::new(64 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("fab");
        let tasks = fabric.spawn_handlers();
        let ip: IpAddr = format!("104.20.30.{idx}").parse().expect("v4");
        hub.set_endpoint_ip(ep, ip);
        let _ = fabric.dht_ping_peer(server.endpoint).await.expect("ping");
        same_global_subnet_peers.push((ep, tasks));
    }
    let admitted_global = same_global_subnet_peers
        .iter()
        .filter(|(ep, _)| server.fabric.dht_routing_table_contains(*ep))
        .count();
    assert!(
        admitted_global <= MAX_CONTACTS_PER_SUBNET_GLOBAL,
        "Global /24 cap must never exceed {MAX_CONTACTS_PER_SUBNET_GLOBAL} (got {admitted_global})"
    );
    assert_eq!(
        admitted_global, MAX_CONTACTS_PER_SUBNET_GLOBAL,
        "With 40 nodes across buckets in one /24, exactly 8 should be admitted"
    );
    for (_, tasks) in same_global_subnet_peers {
        for h in tasks {
            h.abort();
        }
    }
}

/// 9. Strict DHT server vs client-only role separation:
///    `Ephemeral`, `Off`, and `Draining` nodes stay strictly client-only (send `sender_card: None`,
///    keep only read-only `ClientDhtCache`, succeed at iterative `FIND_NODE` & BlindDrop delivery),
///    and NEVER appear in any remote server's k-bucket routing table — even if a malicious client
///    attempts to inject an `Off`/`Draining` card over the wire!
#[tokio::test]
async fn blind_kademlia_dht_strict_client_only_role_separation() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4009, 1_760_000_000_000));

    let server_a = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([0x91; 32]),
        0x91,
        0x91,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let server_b = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([0x92; 32]),
        0x92,
        0x92,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    hub.set_endpoint_ip(server_a.endpoint, "1.2.1.1".parse().expect("ip"));
    hub.set_endpoint_ip(server_b.endpoint, "1.2.2.1".parse().expect("ip"));

    assert!(server_a.fabric.is_dht_server());
    assert!(server_b.fabric.is_dht_server());
    server_a
        .fabric
        .dht_ping_peer(server_b.endpoint)
        .await
        .expect("a ping b");
    assert!(
        server_a
            .fabric
            .dht_routing_table_contains(server_b.endpoint)
    );
    assert!(
        server_b
            .fabric
            .dht_routing_table_contains(server_a.endpoint)
    );

    // Client-only nodes: Ephemeral, mobile/web Intermittent+Off, desktop Durable+Off, and Draining.
    let ephemeral_client = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([0x93; 32]),
        0x93,
        0x93,
        StorageClass::Ephemeral,
        Arc::clone(&env),
        true,
    )
    .await;
    let mobile_off_client = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([0x94; 32]),
        0x94,
        0x94,
        StorageClass::Intermittent,
        Arc::clone(&env),
        true,
    )
    .await;
    mobile_off_client
        .fabric
        .set_blind_drop_custodian_mode(BlindDropCustodianMode::Off);
    let desktop_off_client = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([0x95; 32]),
        0x95,
        0x95,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    desktop_off_client
        .fabric
        .set_blind_drop_custodian_mode(BlindDropCustodianMode::Off);
    let draining_client = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([0x96; 32]),
        0x96,
        0x96,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    draining_client
        .fabric
        .set_blind_drop_custodian_mode(BlindDropCustodianMode::Draining);

    let seed_a_card = server_a
        .fabric
        .build_local_dht_card(false)
        .await
        .expect("a card");
    let target_b_id = server_b
        .fabric
        .build_local_dht_card(false)
        .await
        .expect("b card")
        .dht_node_id();

    for client in [
        &ephemeral_client,
        &mobile_off_client,
        &desktop_off_client,
        &draining_client,
    ] {
        assert!(!client.fabric.is_dht_server());
        assert_eq!(client.fabric.dht_routing_table_len(), 0);
        assert!(
            client
                .fabric
                .ingest_external_dht_cards(vec![seed_a_card.clone()])
                .await
                > 0
        );
        assert_eq!(
            client.fabric.dht_routing_table_len(),
            0,
            "Client-only node must never populate server k-buckets"
        );
        assert!(
            client.fabric.dht_client_cache_len() >= 1,
            "Client-only node must populate read-only ClientDhtCache"
        );

        // Iterative FIND_NODE succeeds for client-only nodes and discovers server_b through server_a!
        let discovered = client.fabric.find_closest_dht_nodes(target_b_id, 3).await;
        assert!(
            discovered.iter().any(|c| c.endpoint == server_b.endpoint),
            "Client-only node must discover server_b via iterative FIND_NODE"
        );
        // Client-only node MUST NEVER appear in either server's routing table!
        assert!(
            !server_a.fabric.dht_routing_table_contains(client.endpoint),
            "Client-only node must NEVER enter server_a's routing table"
        );
        assert!(
            !server_b.fabric.dht_routing_table_contains(client.endpoint),
            "Client-only node must NEVER enter server_b's routing table"
        );
    }

    // Adversarial wire injection: malicious client manually crafts a valid-PoW `Off` card and
    // sends it as `sender_card` on a raw `DhtPing` stream -> server MUST exclude it from routing table!
    let rogue_ep = EndpointId::from_bytes([0x97; 32]);
    let rogue_net = hub.register_endpoint(rogue_ep);
    hub.set_endpoint_ip(rogue_ep, "1.2.9.1".parse().expect("ip"));
    let rogue_signer = SigningKeyPair::from_seed([0x97; 32]);
    let rogue_off_card = BlindDhtNodeCardV1::sign(
        rogue_ep,
        StorageClass::Durable,
        BlindDropCustodianMode::Off,
        1,
        vec!["1.2.9.1:4433".to_owned()],
        &rogue_signer,
    );
    assert!(rogue_off_card.verify());
    let alpn = node_substrate::hal::AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn");
    let conn = rogue_net
        .connect(server_a.endpoint, alpn)
        .await
        .expect("connect");
    let stream = conn.open_bi().await.expect("open_bi");
    stream
        .send_frame(bytes::Bytes::from(
            ConnectionPreambleV1::BlindDrop(BlindDropStreamKind::DhtPing).to_canonical_bytes(),
        ))
        .await
        .expect("send preamble");
    stream
        .send_frame(bytes::Bytes::from(
            DhtPingReq {
                sender_card: Some(rogue_off_card),
            }
            .to_canonical_bytes(),
        ))
        .await
        .expect("send ping");
    let resp_raw = stream.recv_frame().await.expect("recv").expect("ping resp");
    let resp = DhtPingResp::from_canonical_bytes(&resp_raw).expect("decode resp");
    assert!(resp.responder_card.is_some());
    stream.close().await;
    conn.close().await;
    assert!(
        !server_a.fabric.dht_routing_table_contains(rogue_ep),
        "Server routing table MUST reject non-Active (Off/client-only) sender_card on live RPC"
    );
}

/// 10. 24-node sparse topology deterministic memory-HAL DST:
///     - 24 active DHT servers wired in a sparse ring + chord graph (each server knows only 3 peers)
///     - Strictly client-only (`Off`) Alice & Bob know ONLY 1 seed node each (zero `set_blind_anchors`)
///     - Iterative `FIND_NODE` (`alpha = 3`) converges across multiple hops to the EXACT global
///       top-3 XOR-closest custodians across multiple targets
///     - Survives live custodian churn (killing 2 of the top-3 custodians cleanly routes to the
///       exact next-closest live custodians)
///     - Completes end-to-end offline BlindDrop delivery AND offline invitation claim/admission
///       strictly over the sparse 24-node Kademlia DHT!
#[tokio::test]
async fn blind_kademlia_dht_sparse_24_node_iterative_find_node_and_churn_dst() {
    const N_SERVERS: usize = 24;
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4010, 1_760_000_000_000));

    let mut servers: Vec<BlindNode> = Vec::with_capacity(N_SERVERS);
    let mut server_cards: Vec<BlindDhtNodeCardV1> = Vec::with_capacity(N_SERVERS);
    for i in 0..N_SERVERS {
        let tag = u8::try_from(10 + i).expect("tag");
        let node = BlindNode::boot(
            &hub,
            UserIdentity::from_seed([tag; 32]),
            tag,
            tag,
            StorageClass::AlwaysOn,
            Arc::clone(&env),
            true,
        )
        .await;
        let ip: IpAddr = format!("23.45.{}.1", i + 1).parse().expect("ip");
        hub.set_endpoint_ip(node.endpoint, ip);
        let card = node
            .fabric
            .build_local_dht_card(true)
            .await
            .expect("server card");
        server_cards.push(card);
        servers.push(node);
    }

    // Build a sparse deterministic topology: each server only learns 3 neighbors initially
    // (ring +1, ring -1, and chord +7), plus one self-lookup pass so k-buckets reflect a
    // realistic sparse Kademlia overlay without any full mesh or central coordinator.
    for (i, server) in servers.iter().enumerate() {
        let n1 = (i + 1) % N_SERVERS;
        let n2 = (i + N_SERVERS - 1) % N_SERVERS;
        let n3 = (i + 7) % N_SERVERS;
        let _ = server
            .fabric
            .ingest_external_dht_cards(vec![
                server_cards[n1].clone(),
                server_cards[n2].clone(),
                server_cards[n3].clone(),
            ])
            .await;
    }
    for s in &servers {
        s.fabric.run_dht_self_lookup().await;
    }

    // Client-only Alice & Bob know ONLY 1 seed node each (servers[0] and servers[12]), ZERO static anchors!
    let mut alice = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([0xA1; 32]),
        0xA1,
        0xA1,
        StorageClass::Intermittent,
        Arc::clone(&env),
        true,
    )
    .await;
    alice
        .fabric
        .set_blind_drop_custodian_mode(BlindDropCustodianMode::Off);
    let bob = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([0xB2; 32]),
        0xB2,
        0xB2,
        StorageClass::Intermittent,
        Arc::clone(&env),
        true,
    )
    .await;
    bob.fabric
        .set_blind_drop_custodian_mode(BlindDropCustodianMode::Off);

    assert!(
        alice
            .fabric
            .ingest_external_dht_cards(vec![server_cards[0].clone()])
            .await
            > 0
    );
    assert!(
        bob.fabric
            .ingest_external_dht_cards(vec![server_cards[12].clone()])
            .await
            > 0
    );

    // 1. Verify exact global top-3 XOR-closest convergence across 6 distinct targets!
    for t in 0u8..6u8 {
        let target = DhtNodeId::from_bytes([t.wrapping_mul(37).wrapping_add(11); 32]);
        let mut expected: Vec<([u8; 32], EndpointId)> = server_cards
            .iter()
            .map(|c| (target.xor_distance(&c.dht_node_id()), c.endpoint))
            .collect();
        expected.sort_unstable();
        let expected_top3: Vec<EndpointId> = expected.iter().take(3).map(|(_, ep)| *ep).collect();

        let found_alice: Vec<EndpointId> = alice
            .fabric
            .find_closest_dht_nodes(target, 3)
            .await
            .into_iter()
            .map(|c| c.endpoint)
            .collect();
        let found_bob: Vec<EndpointId> = bob
            .fabric
            .find_closest_dht_nodes(target, 3)
            .await
            .into_iter()
            .map(|c| c.endpoint)
            .collect();
        assert_eq!(
            found_alice, expected_top3,
            "Alice iterative FIND_NODE must converge to exact global top-3 XOR-closest servers (target #{t})"
        );
        assert_eq!(
            found_bob, expected_top3,
            "Bob iterative FIND_NODE must converge to exact global top-3 XOR-closest servers (target #{t})"
        );
    }

    // Confirm neither client-only Alice nor Bob entered ANY server's routing table!
    for s in &servers {
        assert!(!s.fabric.dht_routing_table_contains(alice.endpoint));
        assert!(!s.fabric.dht_routing_table_contains(bob.endpoint));
    }

    // 2. End-to-end offline invitation claim & admission over the sparse 24-node DHT!
    //    Alice issues invitation while offline from Bob -> Bob claims via DHT custodians ->
    //    Alice comes back & admits -> Bob receives admission while Alice is offline!
    let space_dom = AccessDomainId::from_bytes([0xE9; 32]);
    let space_id = SpaceId::from_bytes([0xE9; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: space_dom,
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create space");

    let (_, invite_bundle) = alice
        .fabric
        .create_invitation(
            space_dom,
            Some(space_id),
            GrantableRole::Editor,
            GrantAudience::Open {
                max_uses: NonZeroU32::new(1),
            },
            None,
            Some("Sparse DHT Space".to_owned()),
        )
        .await
        .expect("create invite");
    assert_eq!(
        invite_bundle.blind_anchors.len(),
        3,
        "Invitation bundle must anchor to k=3 DHT-discovered custodians"
    );

    // Partition Alice <-> Bob completely for the entire invitation & offline message exchange!
    hub.set_partition(alice.endpoint, bob.endpoint, true);

    // Alice goes completely offline before Bob claims.
    for s in &servers {
        hub.set_partition(alice.endpoint, s.endpoint, true);
    }
    let claim_snapshot = bob
        .fabric
        .claim_invitation(invite_bundle)
        .await
        .expect("bob offline claim");
    assert_eq!(claim_snapshot.phase, InvitationClaimPhase::PendingHost);

    // Bob goes offline; Alice reconnects to DHT, runs maintenance tick, and admits Bob's claim!
    for s in &servers {
        hub.set_partition(bob.endpoint, s.endpoint, true);
        hub.set_partition(alice.endpoint, s.endpoint, false);
    }
    alice.fabric.run_drop_maintenance_tick().await;
    assert!(
        wait_for(|| async {
            alice
                .local
                .effective_role(space_dom, bob.user.user_id())
                .ok()
                .flatten()
                == Some(GrantableRole::Editor.into())
        })
        .await,
        "Alice must pull Bob's offline invite claim from DHT custodians and admit Bob"
    );

    // Alice also writes an offline record (replicated to k=3 DHT custodians), then goes offline!
    let payload = RecordPayloadV1::Inline(
        InlinePayload::new(b"hello-over-24-node-sparse-dht".to_vec()).expect("inline"),
    );
    let (_, rec_id) = alice
        .fabric
        .create_object(
            space_dom,
            ObjectGenesisV1 {
                type_id: TypeId::new("core.note@1").expect("tid"),
                write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
                dag_policy: DagPolicy::mergeable(8).expect("dag"),
                flags: ObjectFlags::NONE,
                creator_user: alice.user.user_id(),
                creation_nonce: [0x99; 32],
                initial_content_root: Some(payload.content_root()),
            },
            Some(payload),
            BoundedCanonicalSet::empty(),
        )
        .await
        .expect("alice write");
    alice.fabric.run_drop_maintenance_tick().await;
    let space_dom_state = alice
        .local
        .domain_state(space_dom)
        .expect("dom")
        .expect("ex");
    let space_secret = alice
        .local
        .domain_phase_secret(space_dom, space_dom_state.head())
        .expect("sec")
        .expect("some");
    let space_bucket = derive_domain_blind_mailbox(space_dom, &space_secret).mailbox_id;
    let top3_for_space = alice
        .fabric
        .discover_blind_drop_custodians_async(space_bucket, 3)
        .await;
    assert_eq!(top3_for_space.len(), 3);
    assert!(
        wait_for(|| async {
            let stored_replicas = servers
                .iter()
                .filter(|s| {
                    top3_for_space.contains(&s.endpoint)
                        && s.fabric.custodian_stored_count(space_bucket) > 0
                })
                .count();
            stored_replicas == 3
        })
        .await,
        "Alice's record must replicate to all k=3 XOR-closest DHT custodians"
    );

    // 3. Custodian Churn: Alice shuts down AND 2 of the top-3 custodians for `space_bucket` die!
    alice.shutdown();
    for s in &servers {
        hub.set_partition(alice.endpoint, s.endpoint, true);
        hub.set_partition(bob.endpoint, s.endpoint, false);
    }
    let killed_set: BTreeSet<EndpointId> = top3_for_space.iter().take(2).copied().collect();
    for s in &mut servers {
        if killed_set.contains(&s.endpoint) {
            s.shutdown();
            hub.set_partition(bob.endpoint, s.endpoint, true);
            for other in &server_cards {
                if other.endpoint != s.endpoint {
                    hub.set_partition(s.endpoint, other.endpoint, true);
                }
            }
        }
    }

    // Bob comes back online:
    // - Recovers offline invitation admission AND Alice's record from the surviving 3rd custodian!
    // - Iterative lookup for `space_bucket` routes around the 2 dead custodians and returns the
    //   exact top-3 surviving live custodians!
    bob.fabric.run_drop_maintenance_tick().await;
    assert!(
        wait_for(|| async { bob.local.domain_state(space_dom).ok().flatten().is_some() }).await,
        "Bob must receive Alice's offline invitation admission from surviving DHT custodians"
    );
    bob.fabric.run_drop_maintenance_tick().await;
    assert!(
        wait_for(|| async {
            bob.local
                .get_record_async(space_dom, rec_id)
                .await
                .ok()
                .flatten()
                .is_some()
        })
        .await,
        "Bob must recover Alice's offline record from the surviving 3rd replica after 2/3 custodian churn"
    );

    let surviving_top3 = bob
        .fabric
        .discover_blind_drop_custodians_async(space_bucket, 3)
        .await;
    let mut expected_surviving: Vec<([u8; 32], EndpointId)> = server_cards
        .iter()
        .filter(|c| !killed_set.contains(&c.endpoint))
        .map(|c| {
            (
                DhtNodeId::from_bucket_id(space_bucket).xor_distance(&c.dht_node_id()),
                c.endpoint,
            )
        })
        .collect();
    expected_surviving.sort_unstable();
    let expected_surviving_top3: Vec<EndpointId> = expected_surviving
        .into_iter()
        .take(3)
        .map(|(_, ep)| ep)
        .collect();
    assert_eq!(
        surviving_top3, expected_surviving_top3,
        "After killing 2/3 top custodians, iterative FIND_NODE must converge to exact next-closest live custodians"
    );
}

/// 11. Relay-only spoofed `card.addrs` anti-eclipse cap & unprobed `FIND_NODE` referral poisoning:
///     - 20 relay-only attackers (`remote_ip == None`) spoofing distinct public `/24`s in
///       `card.addrs` over live `DhtPing` RPCs are capped strictly at
///       `MAX_UNVERIFIED_SUBNET_PER_BUCKET` (10) in bucket 255.
///     - A malicious DHT seed returning a forged referral card for an honest live server in
///       `DhtFindNodeResp::closest` NEVER inserts the unprobed referral into the client's cache
///       or poisons `pinned_vks`; when the client dials the honest server directly, its live
///       authenticated `responder_card` is accepted cleanly.
#[tokio::test]
async fn blind_kademlia_dht_spoofed_addrs_unverified_cap_and_referral_poisoning_blocked() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4011, 1_760_000_000_000));

    let victim = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([0x51; 32]),
        0x51,
        0x51,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    hub.set_endpoint_ip(victim.endpoint, "23.45.100.1".parse().expect("ip"));
    let _ = victim
        .fabric
        .build_local_dht_card(true)
        .await
        .expect("card");
    let victim_id = victim.fabric.local_dht_node_id();

    // 1. Send 20 live DhtPing RPCs from relay-only endpoints (`remote_ip == None`) landing in
    //    victim's bucket 255, each spoofing a DIFFERENT public /24 in `card.addrs`.
    let alpn = node_substrate::AlpnId::try_from_bytes(SPACEKERNEL_ALPN).expect("alpn");
    let mut bucket255_attackers = 0usize;
    for i in 0u16..300u16 {
        let mut raw = [0u8; 32];
        raw[0] = u8::try_from(i & 0xff).expect("u8");
        raw[1] = u8::try_from((i >> 8) & 0xff).expect("u8");
        raw[2] = 0xD7;
        let ep = EndpointId::from_bytes(raw);
        let signer = SigningKeyPair::from_seed(raw);
        let card = BlindDhtNodeCardV1::sign(
            ep,
            StorageClass::AlwaysOn,
            BlindDropCustodianMode::Active,
            1,
            vec![format!(
                "45.{}.{}.7:4433",
                (i % 200) + 1,
                ((i / 200) % 200) + 1
            )],
            &signer,
        );
        if victim_id.bucket_index(&card.dht_node_id()) != Some(255) {
            continue;
        }
        // Intentionally DO NOT call hub.set_endpoint_ip(ep, ...) so conn.remote_ip() == None!
        let attacker_net = hub.register_endpoint(ep);
        let conn = attacker_net
            .connect(victim.endpoint, alpn.clone())
            .await
            .expect("connect");
        let stream = conn.open_bi().await.expect("bi");
        stream
            .send_frame(bytes::Bytes::from(
                ConnectionPreambleV1::BlindDrop(BlindDropStreamKind::DhtPing).to_canonical_bytes(),
            ))
            .await
            .expect("preamble");
        stream
            .send_frame(bytes::Bytes::from(
                DhtPingReq {
                    sender_card: Some(card),
                }
                .to_canonical_bytes(),
            ))
            .await
            .expect("req");
        let _ = stream.recv_frame().await;
        stream.close().await;
        conn.close().await;
        bucket255_attackers += 1;
        if bucket255_attackers >= 20 {
            break;
        }
    }
    assert_eq!(bucket255_attackers, 20);
    let in_bucket_255 = victim
        .fabric
        .dht_contacts_snapshot()
        .into_iter()
        .filter(|c| victim_id.bucket_index(&c.node_id) == Some(255))
        .count();
    assert_eq!(
        in_bucket_255, MAX_UNVERIFIED_SUBNET_PER_BUCKET,
        "Relay-only attackers spoofing distinct public /24s in card.addrs MUST be capped at MAX_UNVERIFIED_SUBNET_PER_BUCKET (10)"
    );

    // 2. Malicious DHT responder returning an unprobed forged referral for `honest_server`
    //    in `DhtFindNodeResp::closest` MUST NOT poison `client`'s cache or `pinned_vks`.
    let honest = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([0x52; 32]),
        0x52,
        0x52,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    hub.set_endpoint_ip(honest.endpoint, "23.45.100.52".parse().expect("ip"));
    let honest_card = honest
        .fabric
        .build_local_dht_card(true)
        .await
        .expect("honest card");

    // Register a raw rogue responder endpoint that returns a forged card for `honest.endpoint`
    // signed by an attacker key (with valid PoW!) in `DhtFindNodeResp::closest`.
    let rogue_ep = EndpointId::from_bytes([0x53; 32]);
    let rogue_signer = SigningKeyPair::from_seed([0x53; 32]);
    let rogue_card = BlindDhtNodeCardV1::sign(
        rogue_ep,
        StorageClass::AlwaysOn,
        BlindDropCustodianMode::Active,
        1,
        vec!["23.45.100.53:4433".to_owned()],
        &rogue_signer,
    );
    let forged_honest_signer = SigningKeyPair::from_seed([0xEE; 32]);
    let forged_honest_referral = BlindDhtNodeCardV1::sign_with_pow_nonce(
        honest.endpoint,
        StorageClass::AlwaysOn,
        BlindDropCustodianMode::Active,
        9_999,
        vec!["23.45.100.52:4433".to_owned()],
        honest_card.dht_pow_nonce,
        &forged_honest_signer,
    );
    assert!(forged_honest_referral.verify());
    let rogue_net = hub.register_endpoint(rogue_ep);
    hub.set_endpoint_ip(rogue_ep, "23.45.100.53".parse().expect("ip"));
    let rogue_card_reply = rogue_card.clone();
    let forged_reply = forged_honest_referral.clone();
    let rogue_task = tokio::spawn(async move {
        while let Some(conn) = rogue_net.accept_connection().await {
            let rc = rogue_card_reply.clone();
            let fc = forged_reply.clone();
            tokio::spawn(async move {
                if let Some(stream) = conn.accept_bi().await {
                    let _ = stream.recv_frame().await;
                    if let Ok(Some(req_bytes)) = stream.recv_frame().await
                        && DhtFindNodeReq::from_canonical_bytes(&req_bytes).is_ok()
                    {
                        let resp = DhtFindNodeResp {
                            responder_card: Some(rc),
                            closest: vec![fc],
                        };
                        let _ = stream
                            .send_frame(bytes::Bytes::from(resp.to_canonical_bytes()))
                            .await;
                    }
                    stream.close().await;
                }
                conn.close().await;
            });
        }
    });

    let client = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([0x54; 32]),
        0x54,
        0x54,
        StorageClass::Intermittent,
        Arc::clone(&env),
        true,
    )
    .await;
    client
        .fabric
        .set_blind_drop_custodian_mode(BlindDropCustodianMode::Off);
    assert_eq!(
        client
            .fabric
            .ingest_external_dht_cards(vec![rogue_card.clone()])
            .await,
        1
    );

    // Client runs iterative FIND_NODE: dials rogue -> receives forged referral for `honest` in
    // shortlist (NOT ingested into cache!) -> dials `honest` directly -> receives genuine
    // live-authenticated `honest_card` and stores `honest`'s real `card_vk`!
    let found = client
        .fabric
        .find_closest_dht_nodes(honest_card.dht_node_id(), 3)
        .await;
    let found_honest = found
        .iter()
        .find(|c| c.endpoint == honest.endpoint)
        .expect("honest server must be found via iterative FIND_NODE");
    assert_eq!(
        found_honest.card_vk, honest_card.card_vk,
        "Live-authenticated responder_card MUST win over forged referral"
    );
    let cached_honest = client
        .fabric
        .dht_contacts_snapshot()
        .into_iter()
        .find(|c| c.card.endpoint == honest.endpoint)
        .expect("honest server cached after live RPC");
    assert_eq!(cached_honest.card.card_vk, honest_card.card_vk);
    assert!(cached_honest.verified_live);
    assert!(cached_honest.is_subnet_verified());

    // Also verify an unprobed referral for an unreachable phantom peer is NEVER inserted into cache!
    rogue_task.abort();
    let phantom_ep = EndpointId::from_bytes([0x55; 32]);
    let phantom_signer = SigningKeyPair::from_seed([0x55; 32]);
    let phantom_card = BlindDhtNodeCardV1::sign(
        phantom_ep,
        StorageClass::AlwaysOn,
        BlindDropCustodianMode::Active,
        1,
        vec!["23.45.100.55:4433".to_owned()],
        &phantom_signer,
    );
    let rogue_ep2 = EndpointId::from_bytes([0x56; 32]);
    let rogue_signer2 = SigningKeyPair::from_seed([0x56; 32]);
    let rogue_card2 = BlindDhtNodeCardV1::sign(
        rogue_ep2,
        StorageClass::AlwaysOn,
        BlindDropCustodianMode::Active,
        1,
        vec!["23.45.100.56:4433".to_owned()],
        &rogue_signer2,
    );
    let rogue_net2 = hub.register_endpoint(rogue_ep2);
    hub.set_endpoint_ip(rogue_ep2, "23.45.100.56".parse().expect("ip"));
    let rc2 = rogue_card2.clone();
    let pc2 = phantom_card.clone();
    let rogue_task2 = tokio::spawn(async move {
        while let Some(conn) = rogue_net2.accept_connection().await {
            let rc = rc2.clone();
            let pc = pc2.clone();
            tokio::spawn(async move {
                if let Some(stream) = conn.accept_bi().await {
                    let _ = stream.recv_frame().await;
                    let _ = stream.recv_frame().await;
                    let resp = DhtFindNodeResp {
                        responder_card: Some(rc),
                        closest: vec![pc],
                    };
                    let _ = stream
                        .send_frame(bytes::Bytes::from(resp.to_canonical_bytes()))
                        .await;
                    stream.close().await;
                }
                conn.close().await;
            });
        }
    });
    let client2 = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([0x57; 32]),
        0x57,
        0x57,
        StorageClass::Intermittent,
        Arc::clone(&env),
        true,
    )
    .await;
    client2
        .fabric
        .set_blind_drop_custodian_mode(BlindDropCustodianMode::Off);
    let _ = client2
        .fabric
        .ingest_external_dht_cards(vec![rogue_card2])
        .await;
    let _ = client2
        .fabric
        .find_closest_dht_nodes(phantom_card.dht_node_id(), 3)
        .await;
    assert!(
        !client2
            .fabric
            .dht_contacts_snapshot()
            .iter()
            .any(|c| c.card.endpoint == phantom_ep),
        "Unprobed/unreachable FIND_NODE referral MUST NEVER enter ClientDhtCache or routing table"
    );
    rogue_task2.abort();
}

/// 12. Storage version gate compliance for `FabricBucket::Meta` & fail-closed corrupt PoW nonce /
///     corrupt sealed DHT signer on `unlock()`:
///     - A fabric store containing ONLY `blind_dht_pow_nonce_v1` in `FabricBucket::Meta` with no
///       `fabric_store_version` MUST fail closed with `HalError::Corrupt`.
///     - A persisted `blind_dht_pow_nonce_v1` matching `self_ep` whose nonce fails the 16-bit PoW
///       difficulty MUST fail closed on boot with `HalError::Corrupt`.
///     - A corrupted sealed DHT card signer row in `NS_SEALED_LOCAL_KV` MUST propagate
///       `HalError::Corrupt` from `unlock()`.
#[tokio::test]
async fn blind_kademlia_dht_storage_version_gate_meta_and_corrupt_pow_nonce_fail_closed() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4012, 1_760_000_000_000));

    // 1. Store containing ONLY `blind_dht_pow_nonce_v1` in FabricBucket::Meta (bucket 0) without
    //    `fabric_store_version` MUST fail closed with HalError::Corrupt!
    let user1 = UserIdentity::from_seed([0x61; 32]);
    let dev1 = DeviceIdentity::from_seed(user1.user_id(), [0x61; 32]);
    let ep1 = EndpointId::from_bytes([0x61; 32]);
    let store1 = InMemoryRawStore::new();
    let local1 = LocalNode::boot_from_store(
        dev1,
        hub.register_endpoint(ep1),
        Arc::new(store1.clone()),
        Arc::new(InMemoryKey::from_seed([0x61; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot local1");
    let valid_nonce1 = solve_dht_id_pow(ep1, DEFAULT_DHT_ID_POW_BITS);
    let mut pow_enc = Encoder::default();
    pow_enc.array(3);
    SchemaVersion.encode(&mut pow_enc);
    ep1.encode(&mut pow_enc);
    pow_enc.unsigned(valid_nonce1);
    store1
        .commit_batch(vec![KvWriteOp::Put {
            ns: KvNamespace::Fabric(0), // FabricBucket::Meta = 0
            key: b"blind_dht_pow_nonce_v1".to_vec(),
            value: bytes::Bytes::from(pow_enc.into_bytes()),
        }])
        .await
        .expect("inject orphan meta row");
    let err1 = FabricNode::boot(
        Arc::clone(&local1),
        PeerCaps::new(
            StorageClass::AlwaysOn,
            NonZeroU32::new(64 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .err()
    .expect("orphan FabricBucket::Meta row without fabric_store_version MUST fail closed");
    assert!(
        matches!(
            err1,
            FabricError::Node(NodeError::Hal(HalError::Corrupt(_)))
        ),
        "expected HalError::Corrupt for unversioned non-empty FabricBucket::Meta, got {err1:?}"
    );

    // 2. Valid store version + corrupt PoW nonce failing 16-bit difficulty MUST fail closed!
    let mut node2 = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([0x62; 32]),
        0x62,
        0x62,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let _ = node2.fabric.build_local_dht_card(true).await.expect("card");
    node2.shutdown();

    let mut bad_nonce = 0u64;
    while verify_dht_id_pow(node2.endpoint, bad_nonce, DEFAULT_DHT_ID_POW_BITS) {
        bad_nonce = bad_nonce.wrapping_add(1);
    }
    let mut bad_enc = Encoder::default();
    bad_enc.array(3);
    SchemaVersion.encode(&mut bad_enc);
    node2.endpoint.encode(&mut bad_enc);
    bad_enc.unsigned(bad_nonce);
    let corrupt_store2 = node2.store.crash_and_recover();
    corrupt_store2
        .commit_batch(vec![KvWriteOp::Put {
            ns: KvNamespace::Fabric(0), // FabricBucket::Meta = 0
            key: b"blind_dht_pow_nonce_v1".to_vec(),
            value: bytes::Bytes::from(bad_enc.into_bytes()),
        }])
        .await
        .expect("inject bad pow nonce");
    let local2 = LocalNode::boot_from_store(
        node2.device.clone(),
        hub.register_endpoint(node2.endpoint),
        Arc::new(corrupt_store2),
        Arc::new(InMemoryKey::from_seed(node2.key_seed)),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot local2");
    let err2 = FabricNode::boot(
        local2,
        PeerCaps::new(
            StorageClass::AlwaysOn,
            NonZeroU32::new(64 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .err()
    .expect("corrupt local PoW nonce MUST fail closed on boot");
    assert!(
        matches!(
            err2,
            FabricError::Node(NodeError::Hal(HalError::Corrupt(_)))
        ),
        "expected HalError::Corrupt for invalid persisted PoW nonce, got {err2:?}"
    );

    // 3. Corrupted sealed DHT card signer row in NS_SEALED_LOCAL_KV MUST propagate HalError::Corrupt
    //    from unlock()!
    let user3 = UserIdentity::from_seed([0x63; 32]);
    let ep3 = EndpointId::from_bytes([0x63; 32]);
    let local3 = LocalNode::open_store(
        hub.register_endpoint(ep3),
        Arc::new(InMemoryRawStore::new()),
        Arc::new(InMemoryKey::from_seed([0x63; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("open local3");
    let _ = local3
        .initialize_identity(&user3, [0x63; 32])
        .await
        .expect("init identity3");
    let fab3 = FabricNode::boot(
        Arc::clone(&local3),
        PeerCaps::new(
            StorageClass::AlwaysOn,
            NonZeroU32::new(64 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("boot fab3");
    let _ = fab3.build_local_dht_card(true).await.expect("card");
    local3
        .put_sealed_local_kv(b"blind_dht_card_signer_v1", &[0xff, 0x00, 0xde, 0xad])
        .await
        .expect("corrupt sealed signer");
    fab3.lock().await.expect("lock fab3");
    let err3 = fab3
        .unlock()
        .await
        .expect_err("unlock() MUST propagate HalError::Corrupt for corrupted sealed DHT signer");
    assert!(
        matches!(
            err3,
            FabricError::Node(NodeError::Hal(HalError::Corrupt(_)))
        ),
        "expected HalError::Corrupt from unlock(), got {err3:?}"
    );
}

/// 13. Rebooted `Off` server probe-starvation fix, client-only `ClientDhtCache` reboot
///     preservation via `boot_with_drop_mode`, and locked-server inbound DHT RPC guard.
#[tokio::test]
async fn blind_kademlia_dht_rebooted_off_server_eviction_client_cache_reboot_and_locked_rpc_guard()
{
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(4013, 1_760_000_000_000));

    let server_a = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([0x71; 32]),
        0x71,
        0x71,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let mut server_b = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([0x72; 32]),
        0x72,
        0x72,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let server_c = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([0x73; 32]),
        0x73,
        0x73,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    hub.set_endpoint_ip(server_a.endpoint, "23.45.100.71".parse().expect("ip"));
    hub.set_endpoint_ip(server_b.endpoint, "23.45.100.72".parse().expect("ip"));
    hub.set_endpoint_ip(server_c.endpoint, "23.45.100.73".parse().expect("ip"));

    // 1. Server A learns ONLY Server B via live ping.
    let card_b = server_a
        .fabric
        .dht_ping_peer(server_b.endpoint)
        .await
        .expect("ping b")
        .expect("active card b");
    assert_eq!(card_b.mode, BlindDropCustodianMode::Active);
    assert!(
        server_a
            .fabric
            .dht_routing_table_contains(server_b.endpoint)
    );

    // Server B shuts down and reboots cleanly in client-only `Off` mode via `boot_with_drop_mode`
    // (no prior `Active` card in memory -> responds `DhtPingResp { responder_card: None }`).
    server_b.shutdown();
    let recovered_b = server_b.store.crash_and_recover();
    let local_b_off = LocalNode::boot_from_store(
        server_b.device.clone(),
        hub.register_endpoint(server_b.endpoint),
        Arc::new(recovered_b),
        Arc::new(InMemoryKey::from_seed(server_b.key_seed)),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("reboot local b");
    let fab_b_off = FabricNode::boot_with_drop_mode(
        local_b_off,
        PeerCaps::new(
            StorageClass::Durable,
            NonZeroU32::new(64 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
        BlindDropCustodianMode::Off,
    )
    .await
    .expect("boot b off");
    let _b_tasks = fab_b_off.spawn_handlers();
    assert!(!fab_b_off.is_dht_server());
    assert_eq!(fab_b_off.dht_routing_table_len(), 0);

    // Advance monotonic clock past refresh interval and run 3 maintenance ticks on Server A.
    // Server B returns `Ok(None)` each time and MUST be evicted (even as Server A's sole contact)!
    env.advance_ms(20 * 60 * 1000);
    for _ in 0..3 {
        server_a.fabric.run_dht_maintenance_tick().await;
    }
    assert!(
        !server_a
            .fabric
            .dht_routing_table_contains(server_b.endpoint),
        "Rebooted Off server returning responder_card: None MUST be evicted after repeated probes"
    );

    // 2. Client-only node boots directly with `boot_with_drop_mode(..., Off)`, pings Server A & C,
    //    then reboots cleanly with `boot_with_drop_mode(..., Off)` -> preserves ClientDhtCache,
    //    verified observed_subnet, and verified_live WITHOUT ever entering Active server mode!
    let client_user = UserIdentity::from_seed([0x74; 32]);
    let client_dev = DeviceIdentity::from_seed(client_user.user_id(), [0x74; 32]);
    let client_ep = EndpointId::from_bytes([0x74; 32]);
    let client_store = InMemoryRawStore::new();
    let client_key_seed = [0x74u8.wrapping_add(90); 32];
    let client_local = LocalNode::boot_from_store(
        client_dev.clone(),
        hub.register_endpoint(client_ep),
        Arc::new(client_store.clone()),
        Arc::new(InMemoryKey::from_seed(client_key_seed)),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot client local");
    let uc = UserControlRecordV1::sign_genesis(
        &client_user,
        UserControlOp::AuthorizeDevice {
            device: client_dev.device_id(),
            hpke_pubkey: client_dev.hpke_public_key(),
        },
    );
    client_local.apply_user_control(uc).await.expect("auth");
    let client_fab = FabricNode::boot_with_drop_mode(
        client_local,
        PeerCaps::new(
            StorageClass::Intermittent,
            NonZeroU32::new(64 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
        BlindDropCustodianMode::Off,
    )
    .await
    .expect("boot client off");
    assert!(!client_fab.is_dht_server());
    assert!(
        client_fab
            .dht_ping_peer(server_a.endpoint)
            .await
            .expect("ping a")
            .is_some()
    );
    assert!(
        client_fab
            .dht_ping_peer(server_c.endpoint)
            .await
            .expect("ping c")
            .is_some()
    );
    assert_eq!(client_fab.dht_routing_table_len(), 0);
    assert_eq!(client_fab.dht_client_cache_len(), 2);

    // Reboot client directly in Off mode -> ClientDhtCache + observed subnets MUST survive!
    let client_recovered = client_store.crash_and_recover();
    let client_local2 = LocalNode::boot_from_store(
        client_dev,
        hub.register_endpoint(client_ep),
        Arc::new(client_recovered),
        Arc::new(InMemoryKey::from_seed(client_key_seed)),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("reboot client local");
    let client_fab2 = FabricNode::boot_with_drop_mode(
        client_local2,
        PeerCaps::new(
            StorageClass::Intermittent,
            NonZeroU32::new(64 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
        BlindDropCustodianMode::Off,
    )
    .await
    .expect("reboot client off");
    assert!(!client_fab2.is_dht_server());
    assert_eq!(client_fab2.dht_routing_table_len(), 0);
    assert_eq!(
        client_fab2.dht_client_cache_len(),
        2,
        "Client-only reboot via boot_with_drop_mode(Off) MUST preserve ClientDhtCache"
    );
    let restored_contacts = client_fab2.dht_contacts_snapshot();
    assert!(
        restored_contacts
            .iter()
            .all(|c| c.verified_live && c.is_subnet_verified()),
        "Rebooted ClientDhtCache MUST preserve verified observed_ip and verified_live"
    );

    // 3. Locked server rejects inbound DhtPing & DhtFindNode cleanly without mutating state
    //    or serving routing contacts.
    let locked_srv = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([0x75; 32]),
        0x75,
        0x75,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    hub.set_endpoint_ip(locked_srv.endpoint, "23.45.100.75".parse().expect("ip"));
    assert!(locked_srv.fabric.is_dht_server());
    locked_srv.fabric.lock().await.expect("lock server");
    assert!(
        !locked_srv.fabric.is_dht_server(),
        "Locked server MUST report is_dht_server() == false"
    );
    assert!(
        server_c
            .fabric
            .dht_ping_peer(locked_srv.endpoint)
            .await
            .is_err(),
        "Locked server MUST close inbound DhtPing without replying"
    );
    assert!(
        !locked_srv
            .fabric
            .dht_routing_table_contains(server_c.endpoint),
        "Locked server MUST NOT ingest sender_card or mutate routing table while locked"
    );
}
