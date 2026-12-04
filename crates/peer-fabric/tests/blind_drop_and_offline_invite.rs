//! Unified self-certifying `BlindDrop` & Offline Invitation end-to-end simulation suite.
//!
//! Covers:
//! 1. Single-user two-device staggered offline sync via a Space-blind anchor.
//! 2. Two-user staggered offline sync + kick/mandatory-rotation instant cryptographic revocation.
//! 3. Asynchronous offline invitation loop across invitee & inviter reboots + multi-use isolation.
//! 4. Anchor `Active -> Draining -> Off` lifecycle transitions (read-only drain preserves queued items).
//! 5. First-write PoW enforcement, per-mailbox FIFO ring eviction, and global LRU flood resistance.
//! 6. Self-certifying `mailbox_id` binding and subscribe challenge signature verification.
//! 7. Equal-peer Gossip/PEX BlindDrop volunteer discovery, reboot persistence, staggered offline
//!    sync without official anchors, anti-PoW bypass, and pinned-key anti-griefing checks.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::Duration;

use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, BaseWritePolicy, BoundedCanonicalSet, DagPolicy, DeviceIdentity,
    DomainControlOp, Ed25519PublicKey, EndpointId, GcStepOutcome, GrantAudience, GrantableRole,
    InlinePayload, LocalNode, MeshEvent, ObjectFlags, ObjectGenesisV1, RecordPayloadV1, Role,
    SigningKeyPair, SpaceId, TypeId, UserControlOp, UserControlRecordV1, UserIdentity, WireValue,
    WritePolicy,
};
use peer_fabric::{
    AppendRecordRequest, BlindCipherEnvelopeV1, BlindDropCustodianMode, BlindMailboxKeys,
    BlindPayloadV1, BlindVolunteerCardV1, BlindVolunteerGossipV1,
    DEFAULT_BLIND_POW_DIFFICULTY_BITS, DEFAULT_VOLUNTEER_POW_BITS, DomainGenesisSpec, DropBucketId,
    DropCandidate, DropEnvelopeV1, DropPutDecision, DropQuotaPolicy, DropTtlMs, FabricCeremonies,
    FabricDataPlane, FabricError, FabricNode, InvitationClaimPhase, PeerCaps, ProtocolFlags,
    StorageClass, blind_volunteer_topic_id, derive_domain_blind_mailbox,
    derive_invite_claim_mailbox_writer, select_blind_drop_custodians, solve_first_write_pow,
    verify_first_write_pow, verify_volunteer_pow,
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

/// 7. Zero-official-anchor equal-peer Gossip/PEX volunteer discovery across unrelated Spaces,
///    persisted volunteer cache across reboots, staggered offline sync, anti-PoW bypass,
///    pinned-key anti-griefing, and genuine `Draining` propagation.
#[tokio::test]
async fn equal_peer_gossip_pex_volunteer_discovery_persistence_offline_sync_and_anti_griefing() {
    // 0. Equal-peer HRW check: an AlwaysOn seed and an AlwaysOn volunteer compete purely by HRW
    //    (no privileged anchor forcing slot).
    let self_ep = EndpointId::from_bytes([0x01; 32]);
    let seed_ep = EndpointId::from_bytes([0x02; 32]);
    let vol_ep = EndpointId::from_bytes([0x03; 32]);
    let mut seed_wins = 0usize;
    let mut vol_wins = 0usize;
    for i in 0u8..64 {
        let bucket = DropBucketId::from_bytes([i; 32]);
        let picked = select_blind_drop_custodians(
            bucket,
            self_ep,
            &[seed_ep],
            &[DropCandidate {
                endpoint: vol_ep,
                storage_class: StorageClass::AlwaysOn,
                is_in_audience: false,
            }],
            1,
        );
        assert_eq!(picked.len(), 1);
        if picked[0].endpoint == seed_ep {
            seed_wins += 1;
        } else if picked[0].endpoint == vol_ep {
            vol_wins += 1;
        }
    }
    assert!(
        seed_wins > 0 && vol_wins > 0,
        "Equal-peer HRW must not force seed slot over equal-tier volunteer (seed={seed_wins}, vol={vol_wins})"
    );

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
    let mut bridge = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([73; 32]),
        73,
        73,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let volunteer = BlindNode::boot(
        &hub,
        UserIdentity::from_seed([74; 32]),
        74,
        74,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;

    // ZERO `set_blind_anchors` calls anywhere in this test!
    // Space 1 = {Alice, Bob, Bridge}; Space 2 = {Bridge, Volunteer}.
    // Partition Alice and Bob from Volunteer during discovery so discovery MUST happen via Bridge PEX!
    hub.set_partition(alice.endpoint, volunteer.endpoint, true);
    hub.set_partition(bob.endpoint, volunteer.endpoint, true);

    exchange_user_controls(&[&alice, &bob, &bridge]).await;
    exchange_user_controls(&[&bridge, &volunteer]).await;

    let space1 = AccessDomainId::from_bytes([0xE1; 32]);
    alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: space1,
            parent_domain: None,
            initial_members: BTreeMap::from([
                (bob.user.user_id(), GrantableRole::Editor),
                (bridge.user.user_id(), GrantableRole::Editor),
            ]),
        })
        .await
        .expect("create space1");
    share_domain(&alice, &[&bob, &bridge], space1).await;

    let space2 = AccessDomainId::from_bytes([0xE2; 32]);
    bridge
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: space2,
            parent_domain: None,
            initial_members: BTreeMap::from([(volunteer.user.user_id(), GrantableRole::Editor)]),
        })
        .await
        .expect("create space2");
    share_domain(&bridge, &[&volunteer], space2).await;

    // Wire known peers strictly along Space boundaries (Alice/Bob never know Volunteer).
    bridge.fabric.add_peer(volunteer.endpoint);
    volunteer.fabric.add_peer(bridge.endpoint);
    bridge.fabric.add_peer(alice.endpoint);
    bridge.fabric.add_peer(bob.endpoint);
    alice.fabric.add_peer(bridge.endpoint);
    bob.fabric.add_peer(bridge.endpoint);

    // 1. Volunteer opts in and joins the equal-peer public volunteer mesh alongside Bridge.
    bridge.fabric.reconcile_volunteer_mesh().await;
    volunteer.fabric.apply_blind_drop_assist_policy(true, 512);
    volunteer.fabric.reconcile_volunteer_mesh().await;

    assert!(
        wait_for(|| async {
            bridge
                .fabric
                .active_volunteer_candidates()
                .iter()
                .any(|c| c.endpoint == volunteer.endpoint)
        })
        .await,
        "Bridge must learn Volunteer's signed card via volunteer gossip"
    );

    // 2. Alice and Bob join the volunteer overlay via Bridge (still partitioned from Volunteer!)
    //    -> Bridge's NeighborUp PEX delivers Volunteer's card across unrelated Spaces!
    alice.fabric.reconcile_volunteer_mesh().await;
    bob.fabric.reconcile_volunteer_mesh().await;

    assert!(
        wait_for(|| async {
            alice
                .fabric
                .active_volunteer_candidates()
                .iter()
                .any(|c| c.endpoint == volunteer.endpoint)
                && bob
                    .fabric
                    .active_volunteer_candidates()
                    .iter()
                    .any(|c| c.endpoint == volunteer.endpoint)
        })
        .await,
        "Alice and Bob must discover Volunteer strictly via Bridge PEX with zero shared Space and zero official anchors"
    );

    // 3. Anti-PoW bypass check: valid Ed25519 signature with invalid PoW MUST be rejected!
    let sybil_ep = EndpointId::from_bytes([0xFE; 32]);
    let sybil_signer = SigningKeyPair::from_seed([0xFA; 32]);
    let mut bad_nonce = 0u64;
    while verify_volunteer_pow(
        sybil_ep,
        sybil_signer.verifying_key(),
        1,
        bad_nonce,
        DEFAULT_VOLUNTEER_POW_BITS,
    ) {
        bad_nonce = bad_nonce.wrapping_add(1);
    }
    let invalid_pow_card = BlindVolunteerCardV1::sign_with_pow_nonce(
        sybil_ep,
        StorageClass::AlwaysOn,
        BlindDropCustodianMode::Active,
        1,
        Vec::new(),
        bad_nonce,
        &sybil_signer,
    );
    assert!(
        !invalid_pow_card.verify(),
        "BlindVolunteerCardV1::verify MUST reject valid Ed25519 signature with invalid PoW"
    );
    alice
        .fabric
        .process_mesh_event(MeshEvent::Message {
            topic: blind_volunteer_topic_id(),
            from: bridge.endpoint,
            frame: bytes::Bytes::from(
                BlindVolunteerGossipV1::Announce(Box::new(invalid_pow_card)).to_canonical_bytes(),
            ),
        })
        .await
        .expect("process invalid pow");
    assert!(
        !alice
            .fabric
            .active_volunteer_candidates()
            .iter()
            .any(|c| c.endpoint == sybil_ep),
        "Volunteer directory MUST reject cards failing PoW"
    );

    // 4. Anti-griefing pinned `volunteer_vk` check: attacker with a DIFFERENT signer tries to
    //    forge a valid-PoW Draining update for `volunteer.endpoint` -> MUST be ignored!
    let attacker_signer = SigningKeyPair::from_seed([0xBA; 32]);
    let forged_drain = BlindVolunteerCardV1::sign(
        volunteer.endpoint,
        StorageClass::AlwaysOn,
        BlindDropCustodianMode::Draining,
        999,
        Vec::new(),
        &attacker_signer,
    );
    assert!(forged_drain.verify());
    alice
        .fabric
        .process_mesh_event(MeshEvent::Message {
            topic: blind_volunteer_topic_id(),
            from: bridge.endpoint,
            frame: bytes::Bytes::from(
                BlindVolunteerGossipV1::Announce(Box::new(forged_drain)).to_canonical_bytes(),
            ),
        })
        .await
        .expect("process forged drain");
    assert!(
        alice
            .fabric
            .active_volunteer_candidates()
            .iter()
            .any(|c| c.endpoint == volunteer.endpoint),
        "Pinned volunteer_vk MUST block third-party Draining griefing cards"
    );

    // 5. Bridge shuts down permanently; Alice and Bob reboot -> persisted `DropVolunteers`
    //    survives reboot without Bridge or any official anchor!
    bridge.shutdown();
    alice.shutdown();
    bob.shutdown();

    let mut alice_rebooted = alice
        .reboot(&hub, StorageClass::Durable, Arc::clone(&env))
        .await;
    let bob_rebooted = bob
        .reboot(&hub, StorageClass::Durable, Arc::clone(&env))
        .await;
    assert!(
        alice_rebooted
            .fabric
            .active_volunteer_candidates()
            .iter()
            .any(|c| c.endpoint == volunteer.endpoint)
            && bob_rebooted
                .fabric
                .active_volunteer_candidates()
                .iter()
                .any(|c| c.endpoint == volunteer.endpoint),
        "Persisted DropVolunteers must survive reboot without Bridge or static anchors"
    );

    // 6. Staggered offline sync strictly through PEX-discovered Volunteer (Alice <-> Bob partitioned).
    hub.set_partition(alice_rebooted.endpoint, volunteer.endpoint, false);
    hub.set_partition(bob_rebooted.endpoint, volunteer.endpoint, false);
    hub.set_partition(alice_rebooted.endpoint, bob_rebooted.endpoint, true);
    hub.set_partition(bob_rebooted.endpoint, volunteer.endpoint, true);

    let payload = RecordPayloadV1::Inline(
        InlinePayload::new(b"synced-via-equal-peer-volunteer".to_vec()).expect("inline"),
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
        wait_for(|| async { volunteer.fabric.custodian_stored_count(space1_bucket) > 0 }).await,
        "Alice must auto-replicate Space 1 record to PEX-discovered Volunteer"
    );

    // Alice shuts down completely; Bob reconnects ONLY to Volunteer and recovers Alice's record!
    hub.set_partition(alice_rebooted.endpoint, volunteer.endpoint, true);
    alice_rebooted.shutdown();
    hub.set_partition(bob_rebooted.endpoint, volunteer.endpoint, false);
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
        "Bob must recover Alice's offline record from PEX-discovered Volunteer while Alice and Bridge are dead"
    );

    // 7. Genuine Draining announcement from Volunteer (same pinned `volunteer_vk`, higher seq)
    //    propagates to Bob and removes Volunteer from active candidates!
    volunteer.fabric.apply_blind_drop_assist_policy(false, 512);
    assert!(
        wait_for(|| async {
            !bob_rebooted
                .fabric
                .active_volunteer_candidates()
                .iter()
                .any(|c| c.endpoint == volunteer.endpoint)
        })
        .await,
        "Genuine Draining announcement from Volunteer must remove it from Bob's active volunteer candidates"
    );
    assert_eq!(
        volunteer.fabric.blind_drop_custodian_mode(),
        BlindDropCustodianMode::Draining,
        "Volunteer with retained items must enter Draining mode rather than immediately dropping cached items"
    );
}
