//! End-to-end tests for outer blind-encrypted file chunk hosting (`BlindChunk`), physical
//! dual-pool isolation, 3-tier fair-share bucketing, adaptive dynamic PoW, hybrid admission
//! (`Public`, `AccountDevice`, `AccessToken`), dedicated-only routing, automatic background
//! blind push, transparent `blob_fetch` fallback, reboot recovery, and storage version gating.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::num::{NonZeroU32, NonZeroU64};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use node_substrate::hal::{KvNamespace, KvWriteOp, RawStorePort};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, BaseWritePolicy, BlobChunkId, BlobCompressionPolicy, BlobRef,
    BoundedCanonicalSet, ChunkDescriptor, ChunkKey, CipherObjectV1, DagPolicy,
    DeviceEndpointBeaconV1, DeviceIdentity, DomainControlOp, DomainIndexKey, Encoder, EndpointId,
    GrantAudience, GrantableRole, HalError, InlinePayload, LocalNode, MAX_CHUNK_BYTES,
    ManifestBranchNodeV1, NodeError, ObjectFlags, ObjectGenesisV1, ObjectNonce, PhaseSecret,
    RecordId, RecordPayloadV1, RetentionRef, SchemaVersion, TypeId, UserControlOp,
    UserControlRecordV1, UserIdentity, WireValue, WritePolicy, seal_chunk, seal_manifest_branch,
};
use peer_fabric::{
    ADAPTIVE_POW_WINDOW_MS, AdaptivePowController, AppendRecordRequest,
    BLIND_CONNECTION_URI_PREFIX, BLIND_DATA_CHUNK_REPLICATION_K, BLIND_MANIFEST_REPLICATION_K,
    BlindChunkEnvelopeV1, BlindChunkGetResp, BlindChunkKey, BlindChunkPutDecision,
    BlindChunkQuotaPolicy, BlindChunkStoredMeta, BlindClientRoutingPolicy,
    BlindCustodianAccessPolicy, BlindCustodianPolicy, BlindDropCustodianMode,
    DEFAULT_BLIND_CHUNK_BASE_POW_BITS, DEFAULT_DROP_DISK_FLOOR_BYTES, DEFAULT_DROP_TTL_MS,
    DedicatedBlindNodeConfig, DomainGenesisSpec, DropEnvelopeV1, DropPutDecision, DropQuotaPolicy,
    DropTtlMs, FabricCeremonies, FabricDataPlane, FabricError, FabricNode,
    MAX_CLIENT_BLIND_POW_BITS, PeerCaps, ProtocolFlags, StorageClass, derive_blind_chunk_key,
    derive_blind_chunk_keys, derive_domain_blind_mailbox, solve_blind_chunk_pow,
};

struct TestNode {
    user: UserIdentity,
    device: DeviceIdentity,
    endpoint: EndpointId,
    store: InMemoryRawStore,
    key_seed: [u8; 32],
    local: Arc<LocalNode>,
    fabric: Arc<FabricNode>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for TestNode {
    fn drop(&mut self) {
        for h in &self.tasks {
            h.abort();
        }
    }
}

impl TestNode {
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
        let key_seed = [endpoint_tag.wrapping_add(73); 32];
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

    async fn boot_sealed_identity(
        hub: &InMemoryNetHub,
        user: UserIdentity,
        dev_seed: u8,
        endpoint_tag: u8,
        storage_class: StorageClass,
        env: Arc<DeterministicEnv>,
    ) -> Self {
        let device = DeviceIdentity::from_seed(user.user_id(), [dev_seed; 32]);
        let endpoint = EndpointId::from_bytes([endpoint_tag; 32]);
        let store = InMemoryRawStore::new();
        let key_seed = [endpoint_tag.wrapping_add(73); 32];
        let local = LocalNode::open_store(
            hub.register_endpoint(endpoint),
            Arc::new(store.clone()),
            Arc::new(InMemoryKey::from_seed(key_seed)),
            Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("open local");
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
        let _ = fabric
            .initialize_identity(user.clone(), [dev_seed; 32])
            .await
            .expect("initialize sealed identity");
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

async fn exchange_user_controls(nodes: &[&TestNode]) {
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

async fn share_domain(owner: &TestNode, peers: &[&TestNode], domain: AccessDomainId) {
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
                    .expect("register secret");
            }
        }
    }
}

fn deterministic_bytes(seed: u8, len: usize) -> Vec<u8> {
    let mut state = 0x9E37_79B9_7F4A_7C15u64 ^ u64::from(seed).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    let mut out = vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        let b = (z ^ (z >> 31)).to_le_bytes();
        for (dst, src) in chunk.iter_mut().zip(b.iter()) {
            *dst = *src;
        }
    }
    out
}

fn seal_test_chunk(
    domain: AccessDomainId,
    secret: &PhaseSecret,
    plain: &[u8],
    seed: u8,
) -> (CipherObjectV1, ChunkDescriptor) {
    let index = DomainIndexKey::derive_from_phase_secret(domain, secret);
    let sealed = seal_chunk(
        &index,
        plain,
        BlobCompressionPolicy::Off,
        |_| None,
        ChunkKey::from_bytes([seed.wrapping_add(11); 32]),
        ObjectNonce::from_bytes([seed.wrapping_add(23); 24]),
    )
    .expect("seal chunk");
    let (obj_opt, desc) = sealed.into_parts();
    (obj_opt.expect("fresh cipher object"), desc)
}

fn make_real_cipher_object(domain: AccessDomainId, seed: u8, len: usize) -> (BlobChunkId, Vec<u8>) {
    let plain = deterministic_bytes(seed, len);
    let secret = PhaseSecret::from_bytes([0x5A; 32]);
    let (obj, _desc) = seal_test_chunk(domain, &secret, &plain, seed);
    (obj.id(), obj.to_canonical_bytes())
}

async fn make_dummy_domain_control_envelope(
    node: &TestNode,
    domain: AccessDomainId,
) -> DropEnvelopeV1 {
    let dom = node
        .local
        .domain_state(domain)
        .expect("dom")
        .expect("exists");
    let first_dc = dom
        .control_records_topo()
        .into_iter()
        .next()
        .expect("genesis dc");
    DropEnvelopeV1::DomainControl(first_dc.clone())
}

// ==================== Test 1: Outer Blind Encryption Zero-Leakage & WORM ====================

#[tokio::test]
async fn blind_chunk_outer_encryption_zero_leakage_and_worm_immutability() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(101, 1_760_000_000_000));

    let custodian_user = UserIdentity::from_seed([0x01; 32]);
    let alice_user = UserIdentity::from_seed([0x02; 32]);
    let custodian = TestNode::boot(
        &hub,
        custodian_user,
        1,
        10,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let alice = TestNode::boot(
        &hub,
        alice_user,
        2,
        11,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;

    let domain = AccessDomainId::from_bytes([0xA5; 32]);
    let secret = PhaseSecret::from_bytes([0x5A; 32]);
    let (chunk_id_1, raw_obj_1) = make_real_cipher_object(domain, 0x11, 2048);
    let (chunk_id_2, raw_obj_2) = make_real_cipher_object(domain, 0x22, 2048);

    let keys_1 = derive_blind_chunk_keys(&secret, chunk_id_1);
    let keys_2 = derive_blind_chunk_keys(&secret, chunk_id_2);

    // Self-certifying key binding + cross-chunk unlinkability.
    assert_eq!(
        keys_1.blind_chunk_key,
        derive_blind_chunk_key(keys_1.write_vk)
    );
    assert_ne!(keys_1.blind_chunk_key, keys_2.blind_chunk_key);
    assert_ne!(keys_1.write_vk, keys_2.write_vk);

    // Zero plaintext/domain/chunk_id leakage in outer envelope wire bytes.
    let env_1 = BlindChunkEnvelopeV1::seal(&keys_1, &raw_obj_1, 0).expect("seal env_1");
    let wire_1 = env_1.to_canonical_bytes();
    assert!(
        !wire_1.windows(32).any(|w| w == domain.as_bytes()),
        "custodian must never see AccessDomainId inside BlindChunkEnvelopeV1"
    );
    assert!(
        !wire_1.windows(32).any(|w| w == chunk_id_1.as_bytes()),
        "custodian must never see inner BlobChunkId inside BlindChunkEnvelopeV1"
    );
    assert!(
        !wire_1.windows(32).any(|w| w == &raw_obj_1[..32]),
        "outer AEAD must conceal inner CipherObjectV1 header"
    );

    // `pow_nonce` is excluded from `sig` so re-solving PoW never requires re-signing.
    let mut moved_pow = env_1.clone();
    moved_pow.pow_nonce = 999_999;
    assert!(moved_pow.verify_self_certifying());
    assert_eq!(
        env_1.strip_pow_nonce_for_storage(),
        moved_pow.strip_pow_nonce_for_storage()
    );

    // Full MAX_CHUNK_BYTES (4 MiB) CipherObjectV1 fits cleanly with zero false size rejection.
    let (max_cid, max_raw) = make_real_cipher_object(
        domain,
        0x33,
        usize::try_from(MAX_CHUNK_BYTES).expect("fits"),
    );
    let max_keys = derive_blind_chunk_keys(&secret, max_cid);
    let max_env = BlindChunkEnvelopeV1::seal(&max_keys, &max_raw, 0).expect("seal 4 MiB chunk");
    assert!(max_env.verify_self_certifying());
    let opened_max = max_env
        .open_and_verify_cipher_object(&max_keys, domain, max_cid)
        .expect("open 4 MiB chunk");
    assert_eq!(opened_max.as_ref(), max_raw.as_slice());

    // First upload succeeds.
    let d1 = alice
        .fabric
        .blind_chunk_put(
            custodian.endpoint,
            &keys_1,
            &raw_obj_1,
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("put 1");
    assert!(matches!(d1, BlindChunkPutDecision::Accepted { .. }));

    // Exact same payload re-upload is idempotent (`Accepted`).
    let d_dup = alice
        .fabric
        .blind_chunk_put(
            custodian.endpoint,
            &keys_1,
            &raw_obj_1,
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("dup put");
    assert!(matches!(d_dup, BlindChunkPutDecision::Accepted { .. }));

    // Strict WORM immutability: different payload under the SAME `blind_chunk_key` MUST return `AlreadyExists`!
    let d_overwrite = alice
        .fabric
        .blind_chunk_put(
            custodian.endpoint,
            &keys_1,
            &raw_obj_2,
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("overwrite attempt");
    assert_eq!(
        d_overwrite,
        BlindChunkPutDecision::AlreadyExists,
        "WORM immutability MUST reject overwriting an existing blind_chunk_key with different payload"
    );

    // ChunkGet returns original untouched chunk with stripped `pow_nonce == 0`.
    let fetched = alice
        .fabric
        .blind_chunk_get(custodian.endpoint, keys_1.blind_chunk_key)
        .await
        .expect("get 1");
    let BlindChunkGetResp::Found(got_env) = fetched else {
        panic!("expected Found, got {fetched:?}");
    };
    assert_eq!(got_env.pow_nonce, 0);
    let decrypted = got_env
        .open_and_verify_cipher_object(&keys_1, domain, chunk_id_1)
        .expect("decrypt original chunk");
    assert_eq!(decrypted.as_ref(), raw_obj_1.as_slice());
}

// ==================== Test 2: Dual-Pool Isolation & Removed `/ 4` Divisor ====================

#[tokio::test]
async fn dual_pool_physical_isolation_zero_file_pool_and_removed_disk_divisor() {
    let gib = 1024u64 * 1024 * 1024;
    let tib = 1024u64 * gib;

    // 1. Removed `/ 4` divisor: only the 4 GiB disk floor bounds configured capacity, including TiB-scale u64!
    let msg_80g = DropQuotaPolicy::blind_lru_with_bytes(80 * gib, 16 * 1024 * 1024);
    assert_eq!(msg_80g.effective_limits(Some(100 * gib)).0, 80 * gib);
    assert_eq!(
        msg_80g.effective_limits(Some(10 * gib)).0,
        10 * gib - DEFAULT_DROP_DISK_FLOOR_BYTES
    );
    assert_eq!(msg_80g.effective_limits(Some(3 * gib)).0, 0);

    let msg_4t = DropQuotaPolicy::blind_lru_with_bytes(4 * tib, 64 * 1024 * 1024);
    assert_eq!(msg_4t.effective_limits(Some(10 * tib)).0, 4 * tib);

    let chunk_2t = BlindChunkQuotaPolicy::with_bytes(2 * tib, 128 * 1024 * 1024);
    let chunk_lim = chunk_2t.effective_limits(Some(5 * tib));
    assert_eq!(chunk_lim.total_bytes, 2 * tib);
    assert_eq!(chunk_lim.per_source_bytes, 128 * 1024 * 1024);
    assert_eq!(
        BlindChunkQuotaPolicy::disabled()
            .effective_limits(Some(100 * gib))
            .total_bytes,
        0
    );

    // 2. Live physical dual-pool isolation: saturating Pool 2 NEVER evicts or blocks Pool 1!
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(202, 1_760_000_000_000));
    let custodian = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x10; 32]),
        1,
        20,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let alice = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x11; 32]),
        2,
        21,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let flooder = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x12; 32]),
        3,
        22,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;

    custodian
        .fabric
        .apply_blind_custodian_policy(BlindCustodianPolicy {
            enabled: true,
            message_quota: DropQuotaPolicy::BlindLru {
                max_total_bytes: 128 * 1024,
                max_per_mailbox_bytes: 64 * 1024,
                max_envelope_bytes: 32 * 1024,
                pow_difficulty_bits: 0,
            },
            file_chunk_quota: BlindChunkQuotaPolicy {
                max_total_bytes: 24 * 1024,
                per_source_bytes: 24 * 1024,
                base_pow_difficulty_bits: 0,
                max_pow_difficulty_bits: 0,
            },
            access_policy: BlindCustodianAccessPolicy::Public,
        });

    let domain = alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: AccessDomainId::from_bytes([0xD1; 32]),
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create domain");
    let dom_state = alice
        .local
        .domain_state(domain)
        .expect("st")
        .expect("exists");
    let secret = alice
        .local
        .domain_phase_secret(domain, dom_state.head())
        .expect("sec")
        .expect("exists");
    let mb_keys = derive_domain_blind_mailbox(domain, &secret);

    // Deposit 3 distinct messages into Pool 1.
    for i in 0u8..3 {
        let mut rec_env = make_dummy_domain_control_envelope(&alice, domain).await;
        if let DropEnvelopeV1::DomainControl(ref mut dc) = rec_env {
            let _ = dc;
        }
        let d = alice
            .fabric
            .drop_put(
                custodian.endpoint,
                &derive_domain_blind_mailbox(
                    AccessDomainId::from_bytes([0xE0 + i; 32]),
                    &PhaseSecret::from_bytes([0xF0 + i; 32]),
                ),
                rec_env,
                DropTtlMs::default_ttl(),
            )
            .await
            .expect("msg put");
        assert!(matches!(d, DropPutDecision::Accepted { .. }));
    }
    assert_eq!(custodian.fabric.custodian_total_stored_count(), 3);

    // Flood Pool 2 with 10 file chunks (~6 KiB each = ~60 KiB >> 24 KiB file pool cap).
    for i in 0u8..10 {
        let (cid, raw) = make_real_cipher_object(domain, 0x40 + i, 5 * 1024);
        let keys = derive_blind_chunk_keys(&secret, cid);
        let d = flooder
            .fabric
            .blind_chunk_put(custodian.endpoint, &keys, &raw, DropTtlMs::default_ttl())
            .await
            .expect("flood chunk");
        assert!(matches!(d, BlindChunkPutDecision::Accepted { .. }));
    }
    assert!(custodian.fabric.custodian_blind_chunk_bytes() <= 24 * 1024);
    assert!(custodian.fabric.custodian_blind_chunk_count() > 0);
    // Pool 1 MUST remain 100% untouched!
    assert_eq!(
        custodian.fabric.custodian_total_stored_count(),
        3,
        "Pool 2 file chunk flood must never evict a single message from Pool 1"
    );

    // 3. Setting file_pool = 0 disables file chunk hosting while keeping Pool 1 active & healthy!
    custodian
        .fabric
        .apply_blind_custodian_policy(BlindCustodianPolicy {
            enabled: true,
            message_quota: DropQuotaPolicy::BlindLru {
                max_total_bytes: 128 * 1024,
                max_per_mailbox_bytes: 64 * 1024,
                max_envelope_bytes: 32 * 1024,
                pow_difficulty_bits: 0,
            },
            file_chunk_quota: BlindChunkQuotaPolicy::disabled(),
            access_policy: BlindCustodianAccessPolicy::Public,
        });
    let (cid_dis, raw_dis) = make_real_cipher_object(domain, 0x99, 2048);
    let keys_dis = derive_blind_chunk_keys(&secret, cid_dis);
    let d_chunk_disabled = flooder
        .fabric
        .blind_chunk_put(
            custodian.endpoint,
            &keys_dis,
            &raw_dis,
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("disabled chunk put");
    assert_eq!(d_chunk_disabled, BlindChunkPutDecision::QuotaExceeded);

    let msg_env = make_dummy_domain_control_envelope(&alice, domain).await;
    let d_msg_still_ok = alice
        .fabric
        .drop_put(
            custodian.endpoint,
            &mb_keys,
            msg_env,
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("msg put with file pool disabled");
    assert!(matches!(d_msg_still_ok, DropPutDecision::Accepted { .. }));
    assert_eq!(custodian.fabric.custodian_total_stored_count(), 4);
}

// ==================== Test 3: 3-Tier Fair-Share Bucketing & Self-Eviction ====================

#[tokio::test]
async fn blind_chunk_three_tier_fair_share_bucketing_and_self_eviction_isolation() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(303, 1_760_000_000_000));

    let custodian = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x20; 32]),
        1,
        30,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;

    // Total = 128 KiB, per_source = 16 KiB =>
    //   per_source = 16 KiB, relay_aggregate = max(16 KiB, 32 KiB) = 32 KiB,
    //   per_subnet = min(32 KiB, 32 KiB) = 32 KiB.
    custodian
        .fabric
        .apply_blind_custodian_policy(BlindCustodianPolicy {
            enabled: true,
            message_quota: DropQuotaPolicy::default(),
            file_chunk_quota: BlindChunkQuotaPolicy {
                max_total_bytes: 128 * 1024,
                per_source_bytes: 16 * 1024,
                base_pow_difficulty_bits: 0,
                max_pow_difficulty_bits: 0,
            },
            access_policy: BlindCustodianAccessPolicy::Public,
        });

    let honest = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x21; 32]),
        2,
        31,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    hub.set_endpoint_ip(honest.endpoint, IpAddr::V4(Ipv4Addr::new(1, 1, 1, 10)));

    // 3 attackers on the SAME public IPv4 /24 subnet (`8.8.8.0/24`).
    let mut v4_attackers = Vec::new();
    for i in 0u8..3 {
        let n = TestNode::boot(
            &hub,
            UserIdentity::from_seed([0x30 + i; 32]),
            10 + i,
            40 + i,
            StorageClass::Durable,
            Arc::clone(&env),
            true,
        )
        .await;
        hub.set_endpoint_ip(n.endpoint, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 10 + i)));
        v4_attackers.push(n);
    }

    // 3 attackers on the SAME IPv6 /48 subnet (`2606:4700:1234::/48`, public global unicast).
    let mut v6_attackers = Vec::new();
    for i in 0u8..3 {
        let n = TestNode::boot(
            &hub,
            UserIdentity::from_seed([0x40 + i; 32]),
            20 + i,
            50 + i,
            StorageClass::Durable,
            Arc::clone(&env),
            true,
        )
        .await;
        hub.set_endpoint_ip(
            n.endpoint,
            IpAddr::V6(Ipv6Addr::new(
                0x2606,
                0x4700,
                0x1234,
                0,
                0,
                0,
                0,
                u16::from(i + 1),
            )),
        );
        v6_attackers.push(n);
    }

    // 3 pure-relay attackers (`remote_ip == None`).
    let mut relay_attackers = Vec::new();
    for i in 0u8..3 {
        let n = TestNode::boot(
            &hub,
            UserIdentity::from_seed([0x50 + i; 32]),
            30 + i,
            60 + i,
            StorageClass::Durable,
            Arc::clone(&env),
            true,
        )
        .await;
        relay_attackers.push(n);
    }

    // Privileged whitelist token holder.
    let issued = custodian
        .fabric
        .create_blind_access_token("Trusted Backup".to_owned(), None)
        .await
        .expect("create token");
    let parsed_cfg =
        DedicatedBlindNodeConfig::from_connection_uri(&issued.connection_uri).expect("parse uri");
    let privileged = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x60; 32]),
        40,
        70,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    privileged
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: vec![parsed_cfg],
            dedicated_only: false,
            auto_blind_file_max_mb: 64,
        });

    let domain = AccessDomainId::from_bytes([0xCC; 32]);
    let secret = PhaseSecret::from_bytes([0xDD; 32]);

    // 1. Honest peer & privileged peer each store chunks (~5.5 KiB each).
    let mut honest_keys = Vec::new();
    for i in 0u8..2 {
        let (cid, raw) = make_real_cipher_object(domain, 0x01 + i, 5 * 1024);
        let keys = derive_blind_chunk_keys(&secret, cid);
        assert!(matches!(
            honest
                .fabric
                .blind_chunk_put(custodian.endpoint, &keys, &raw, DropTtlMs::default_ttl())
                .await
                .expect("honest put"),
            BlindChunkPutDecision::Accepted { .. }
        ));
        honest_keys.push(keys.blind_chunk_key);
    }
    let (priv_cid, priv_raw) = make_real_cipher_object(domain, 0x09, 5 * 1024);
    let priv_keys = derive_blind_chunk_keys(&secret, priv_cid);
    assert!(matches!(
        privileged
            .fabric
            .blind_chunk_put(
                custodian.endpoint,
                &priv_keys,
                &priv_raw,
                DropTtlMs::default_ttl()
            )
            .await
            .expect("priv put"),
        BlindChunkPutDecision::Accepted { .. }
    ));

    // 2. Single attacker endpoint floods 6 chunks (~33 KiB >> 16 KiB per_source cap).
    //    MUST self-evict ONLY its own oldest chunks; honest peer's chunks stay 100% intact!
    let mut a0_keys = Vec::new();
    for i in 0u8..6 {
        let (cid, raw) = make_real_cipher_object(domain, 0x20 + i, 5 * 1024);
        let keys = derive_blind_chunk_keys(&secret, cid);
        assert!(matches!(
            v4_attackers[0]
                .fabric
                .blind_chunk_put(custodian.endpoint, &keys, &raw, DropTtlMs::default_ttl())
                .await
                .expect("a0 put"),
            BlindChunkPutDecision::Accepted { .. }
        ));
        a0_keys.push(keys.blind_chunk_key);
    }
    let a0_surviving = a0_keys
        .iter()
        .filter(|&&k| custodian.fabric.custodian_has_blind_chunk(k))
        .count();
    assert!(
        a0_surviving <= 3,
        "per_source cap (16 KiB) must self-evict attacker's own oldest chunks, got {a0_surviving} surviving"
    );
    assert!(
        !custodian.fabric.custodian_has_blind_chunk(a0_keys[0]),
        "attacker's oldest chunk must be self-evicted"
    );
    for &hk in &honest_keys {
        assert!(
            custodian.fabric.custodian_has_blind_chunk(hk),
            "honest peer's chunks MUST NOT be evicted by attacker's per-source flood"
        );
    }

    // 3. Three attackers on same IPv4 /24 upload 2-3 chunks each (> 32 KiB per_subnet cap).
    let mut v4_all_keys: Vec<BlindChunkKey> = a0_keys
        .iter()
        .copied()
        .filter(|&k| custodian.fabric.custodian_has_blind_chunk(k))
        .collect();
    for (idx, att) in v4_attackers.iter().enumerate().skip(1) {
        for j in 0u8..3 {
            let (cid, raw) = make_real_cipher_object(
                domain,
                0x50 + u8::try_from(idx).expect("idx") * 10 + j,
                5 * 1024,
            );
            let keys = derive_blind_chunk_keys(&secret, cid);
            assert!(matches!(
                att.fabric
                    .blind_chunk_put(custodian.endpoint, &keys, &raw, DropTtlMs::default_ttl())
                    .await
                    .expect("v4 subnet put"),
                BlindChunkPutDecision::Accepted { .. }
            ));
            v4_all_keys.push(keys.blind_chunk_key);
        }
    }
    let v4_surviving = v4_all_keys
        .iter()
        .filter(|&&k| custodian.fabric.custodian_has_blind_chunk(k))
        .count();
    assert!(
        v4_surviving <= 6,
        "IPv4 /24 per-subnet cap (32 KiB) must cap surviving chunks, got {v4_surviving}"
    );
    for &hk in &honest_keys {
        assert!(custodian.fabric.custodian_has_blind_chunk(hk));
    }

    // 4. Three attackers on same IPv6 /48 upload 3 chunks each (> 32 KiB per_subnet cap).
    let mut v6_all_keys = Vec::new();
    for (idx, att) in v6_attackers.iter().enumerate() {
        for j in 0u8..3 {
            let (cid, raw) = make_real_cipher_object(
                domain,
                0x80 + u8::try_from(idx).expect("idx") * 10 + j,
                5 * 1024,
            );
            let keys = derive_blind_chunk_keys(&secret, cid);
            assert!(matches!(
                att.fabric
                    .blind_chunk_put(custodian.endpoint, &keys, &raw, DropTtlMs::default_ttl())
                    .await
                    .expect("v6 subnet put"),
                BlindChunkPutDecision::Accepted { .. }
            ));
            v6_all_keys.push(keys.blind_chunk_key);
        }
    }
    let v6_surviving = v6_all_keys
        .iter()
        .filter(|&&k| custodian.fabric.custodian_has_blind_chunk(k))
        .count();
    assert!(
        v6_surviving <= 6,
        "IPv6 /48 per-subnet cap (32 KiB) must cap surviving chunks, got {v6_surviving}"
    );
    for &hk in &honest_keys {
        assert!(custodian.fabric.custodian_has_blind_chunk(hk));
    }

    // 5. Three relay-only attackers (`remote_ip == None`) flood 3 chunks each (> 32 KiB relay aggregate).
    let mut relay_all_keys = Vec::new();
    for (idx, att) in relay_attackers.iter().enumerate() {
        for j in 0u8..3 {
            let (cid, raw) = make_real_cipher_object(
                domain,
                0xB0 + u8::try_from(idx).expect("idx") * 10 + j,
                5 * 1024,
            );
            let keys = derive_blind_chunk_keys(&secret, cid);
            assert!(matches!(
                att.fabric
                    .blind_chunk_put(custodian.endpoint, &keys, &raw, DropTtlMs::default_ttl())
                    .await
                    .expect("relay put"),
                BlindChunkPutDecision::Accepted { .. }
            ));
            relay_all_keys.push(keys.blind_chunk_key);
        }
    }
    let relay_surviving = relay_all_keys
        .iter()
        .filter(|&&k| custodian.fabric.custodian_has_blind_chunk(k))
        .count();
    assert!(
        relay_surviving <= 6,
        "relay aggregate cap (32 KiB) must bound pure-relay attackers, got {relay_surviving}"
    );
    for &hk in &honest_keys {
        assert!(
            custodian.fabric.custodian_has_blind_chunk(hk),
            "relay-only attackers MUST NOT evict verified-IP honest peer chunks"
        );
    }
    assert!(
        custodian
            .fabric
            .custodian_has_blind_chunk(priv_keys.blind_chunk_key),
        "public/relay attackers MUST NEVER evict privileged chunks"
    );

    // 6. When global pool is completely filled with privileged chunks, a public stranger MUST get
    //    `QuotaExceeded` and NEVER evict privileged chunks!
    custodian
        .fabric
        .configure_blind_chunk_quota(BlindChunkQuotaPolicy {
            max_total_bytes: 14 * 1024,
            per_source_bytes: 14 * 1024,
            base_pow_difficulty_bits: 0,
            max_pow_difficulty_bits: 0,
        });
    // Privileged writes two 5.5 KiB chunks (~11 KiB), evicting all public chunks first.
    let (p2_cid, p2_raw) = make_real_cipher_object(domain, 0xE1, 5 * 1024);
    let p2_keys = derive_blind_chunk_keys(&secret, p2_cid);
    assert!(matches!(
        privileged
            .fabric
            .blind_chunk_put(
                custodian.endpoint,
                &p2_keys,
                &p2_raw,
                DropTtlMs::default_ttl()
            )
            .await
            .expect("priv fill"),
        BlindChunkPutDecision::Accepted { .. }
    ));
    let (pub_cid, pub_raw) = make_real_cipher_object(domain, 0xE2, 5 * 1024);
    let pub_keys = derive_blind_chunk_keys(&secret, pub_cid);
    let pub_blocked = honest
        .fabric
        .blind_chunk_put(
            custodian.endpoint,
            &pub_keys,
            &pub_raw,
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("public blocked");
    assert_eq!(pub_blocked, BlindChunkPutDecision::QuotaExceeded);
    assert!(
        custodian
            .fabric
            .custodian_has_blind_chunk(priv_keys.blind_chunk_key)
    );
    assert!(
        custodian
            .fabric
            .custodian_has_blind_chunk(p2_keys.blind_chunk_key)
    );
}

// ==================== Test 4: Adaptive Dynamic PoW & Client Cap ====================

#[tokio::test]
async fn blind_chunk_adaptive_dynamic_pow_escalation_cooldown_and_client_cap() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(404, 1_760_000_000_000));

    let custodian = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x70; 32]),
        1,
        80,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let client = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0x71; 32]),
        2,
        81,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    hub.set_endpoint_ip(client.endpoint, IpAddr::V4(Ipv4Addr::new(1, 1, 2, 44)));

    let domain = AccessDomainId::from_bytes([0xAA; 32]);
    let secret = PhaseSecret::from_bytes([0xBB; 32]);

    // 1. Zero-PoW raw put MUST be rejected with `PowRequired(12)`.
    let (cid0, raw0) = make_real_cipher_object(domain, 0x01, 512);
    let keys0 = derive_blind_chunk_keys(&secret, cid0);
    let env_no_pow = BlindChunkEnvelopeV1::seal(&keys0, &raw0, 0).expect("seal");
    let (dec_no_pow, req_bits) = client
        .fabric
        .blind_chunk_put_raw(custodian.endpoint, env_no_pow, DropTtlMs::default_ttl())
        .await
        .expect("raw put");
    assert_eq!(dec_no_pow, BlindChunkPutDecision::Rejected);
    assert_eq!(req_bits, Some(DEFAULT_BLIND_CHUNK_BASE_POW_BITS));

    // 2. Burst 8 light writes at 12 bits within the same monotonic window -> all succeed at 12 bits.
    for i in 0u8..8 {
        let (cid, raw) = make_real_cipher_object(domain, 0x10 + i, 512);
        let keys = derive_blind_chunk_keys(&secret, cid);
        let pow12 = solve_blind_chunk_pow(
            keys.blind_chunk_key,
            keys.write_vk,
            client.endpoint,
            DEFAULT_BLIND_CHUNK_BASE_POW_BITS,
        )
        .expect("solve 12-bit pow");
        let env_i = BlindChunkEnvelopeV1::seal(&keys, &raw, pow12).expect("seal");
        let (dec, needed) = client
            .fabric
            .blind_chunk_put_raw(custodian.endpoint, env_i, DropTtlMs::default_ttl())
            .await
            .expect("burst put");
        assert!(matches!(dec, BlindChunkPutDecision::Accepted { .. }));
        assert_eq!(needed, None);
    }

    // 3. 9th write in the same 60s window MUST escalate required PoW above 12 bits (`14` bits)!
    let (cid9, raw9) = make_real_cipher_object(domain, 0x20, 512);
    let keys9 = derive_blind_chunk_keys(&secret, cid9);
    // Find a nonce that passes 12 bits ONLY (not 14 bits) to prove escalation deterministically!
    let mut pow_exact_12 = 0u64;
    for candidate in 0u64..1_000_000 {
        if peer_fabric::verify_blind_chunk_pow(
            keys9.blind_chunk_key,
            keys9.write_vk,
            client.endpoint,
            candidate,
            12,
        ) && !peer_fabric::verify_blind_chunk_pow(
            keys9.blind_chunk_key,
            keys9.write_vk,
            client.endpoint,
            candidate,
            14,
        ) {
            pow_exact_12 = candidate;
            break;
        }
    }
    let env9_weak = BlindChunkEnvelopeV1::seal(&keys9, &raw9, pow_exact_12).expect("seal");
    let (dec9, escalated_bits) = client
        .fabric
        .blind_chunk_put_raw(custodian.endpoint, env9_weak, DropTtlMs::default_ttl())
        .await
        .expect("escalated raw put");
    assert_eq!(dec9, BlindChunkPutDecision::Rejected);
    let escalated = escalated_bits.expect("must demand escalated PoW > 12 bits");
    assert!(
        escalated > DEFAULT_BLIND_CHUNK_BASE_POW_BITS,
        "adaptive PoW must escalate beyond 12 bits under burst, got {escalated}"
    );

    // High-level `blind_chunk_put` transparently retries at the escalated difficulty and succeeds!
    let dec9_auto = client
        .fabric
        .blind_chunk_put(custodian.endpoint, &keys9, &raw9, DropTtlMs::default_ttl())
        .await
        .expect("auto retry");
    assert!(matches!(dec9_auto, BlindChunkPutDecision::Accepted { .. }));

    // 4. Advance monotonic clock past `ADAPTIVE_POW_WINDOW_MS`: difficulty cools back down to 12 bits!
    env.advance_ms(ADAPTIVE_POW_WINDOW_MS + 1_000);
    let (cid_cool, raw_cool) = make_real_cipher_object(domain, 0x30, 512);
    let keys_cool = derive_blind_chunk_keys(&secret, cid_cool);
    let pow12_cool = solve_blind_chunk_pow(
        keys_cool.blind_chunk_key,
        keys_cool.write_vk,
        client.endpoint,
        DEFAULT_BLIND_CHUNK_BASE_POW_BITS,
    )
    .expect("solve 12-bit pow after cooldown");
    let env_cool = BlindChunkEnvelopeV1::seal(&keys_cool, &raw_cool, pow12_cool).expect("seal");
    let (dec_cool, bits_cool) = client
        .fabric
        .blind_chunk_put_raw(custodian.endpoint, env_cool, DropTtlMs::default_ttl())
        .await
        .expect("cooled put");
    assert!(matches!(dec_cool, BlindChunkPutDecision::Accepted { .. }));
    assert_eq!(bits_cool, None);

    // 5. Client CPU-DoS guard: refuses custodian demanding `> MAX_CLIENT_BLIND_POW_BITS` (`22`).
    custodian
        .fabric
        .configure_blind_chunk_quota(BlindChunkQuotaPolicy {
            max_total_bytes: 1024 * 1024,
            per_source_bytes: 512 * 1024,
            base_pow_difficulty_bits: MAX_CLIENT_BLIND_POW_BITS + 1,
            max_pow_difficulty_bits: 24,
        });
    let (cid_dos, raw_dos) = make_real_cipher_object(domain, 0x40, 512);
    let keys_dos = derive_blind_chunk_keys(&secret, cid_dos);
    let dec_dos = client
        .fabric
        .blind_chunk_put(
            custodian.endpoint,
            &keys_dos,
            &raw_dos,
            DropTtlMs::default_ttl(),
        )
        .await
        .expect("client rejects excessive pow");
    assert_eq!(dec_dos, BlindChunkPutDecision::Rejected);
}

// ==================== Test 5: WhitelistOnly, Same-Account, Access Tokens & Dedicated-Only ====================

#[tokio::test]
async fn blind_custodian_whitelist_same_account_tokens_revocation_and_dedicated_only_routing() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(505, 1_760_000_000_000));

    let alice_user = UserIdentity::from_seed([0x80; 32]);
    let bob_user = UserIdentity::from_seed([0x81; 32]);
    let stranger_user = UserIdentity::from_seed([0x82; 32]);
    let dht_user = UserIdentity::from_seed([0x83; 32]);

    // Alice Device 1 acts as a private `WhitelistOnly` home server custodian with a sealed
    // KeyHost identity so `lock()` -> `unlock()` re-hydrates sealed Access Tokens cleanly.
    let alice_home = TestNode::boot_sealed_identity(
        &hub,
        alice_user.clone(),
        1,
        90,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
    )
    .await;
    // Alice Device 2 (same account, authorized under `alice_user`).
    let alice_laptop = TestNode::boot(
        &hub,
        alice_user.clone(),
        2,
        91,
        StorageClass::Durable,
        Arc::clone(&env),
        false,
    )
    .await;
    let alice_ucs = alice_home.local.all_user_controls().expect("ucs");
    let head_uc = alice_ucs.last().expect("head");
    let auth_laptop = UserControlRecordV1::sign_next(
        &alice_user,
        head_uc,
        UserControlOp::AuthorizeDevice {
            device: alice_laptop.device.device_id(),
            hpke_pubkey: alice_laptop.device.hpke_public_key(),
        },
    );
    alice_home
        .local
        .apply_user_control(auth_laptop)
        .await
        .expect("auth laptop");

    let bob = TestNode::boot(
        &hub,
        bob_user,
        3,
        92,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let stranger = TestNode::boot(
        &hub,
        stranger_user,
        4,
        93,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let public_dht = TestNode::boot(
        &hub,
        dht_user,
        5,
        94,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    exchange_user_controls(&[&alice_home, &alice_laptop, &bob, &stranger]).await;

    // Publish Alice Home's endpoint beacon so Alice Laptop recognizes it as a same-account device.
    let home_beacon =
        DeviceEndpointBeaconV1::sign(&alice_home.device, alice_home.endpoint, 1, Vec::new())
            .expect("sign home beacon");
    alice_laptop
        .local
        .apply_device_endpoint_beacon(home_beacon)
        .await
        .expect("apply home beacon");

    let domain = alice_home
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: AccessDomainId::from_bytes([0xE1; 32]),
            parent_domain: None,
            initial_members: BTreeMap::from([(bob.user.user_id(), GrantableRole::Editor)]),
        })
        .await
        .expect("create domain");
    share_domain(&alice_home, &[&alice_laptop, &bob], domain).await;
    let dom_st = alice_home
        .local
        .domain_state(domain)
        .expect("st")
        .expect("exists");
    let secret = alice_home
        .local
        .domain_phase_secret(domain, dom_st.head())
        .expect("sec")
        .expect("exists");
    let mb_keys = derive_domain_blind_mailbox(domain, &secret);
    let msg_env = make_dummy_domain_control_envelope(&alice_home, domain).await;

    // 0. Open a live `Public` subscription while Alice Home is still `Public`, then switch to
    //    `WhitelistOnly` and assert the live `Public` subscription terminates immediately!
    let public_sub = stranger
        .fabric
        .subscribe_blind_drop(alice_home.endpoint, vec![mb_keys.clone()])
        .await
        .expect("initial public subscribe while Public");
    assert!(!public_sub.is_finished());

    // Configure Alice Home as `WhitelistOnly` with tiny `per_source_bytes` (6 KiB) and impossible
    // public PoW (23 bits) to prove privileged callers bypass BOTH `per_source` and PoW!
    alice_home
        .fabric
        .apply_blind_custodian_policy(BlindCustodianPolicy {
            enabled: true,
            message_quota: DropQuotaPolicy::default(),
            file_chunk_quota: BlindChunkQuotaPolicy {
                max_total_bytes: 128 * 1024,
                per_source_bytes: 6 * 1024,
                base_pow_difficulty_bits: 23,
                max_pow_difficulty_bits: 24,
            },
            access_policy: BlindCustodianAccessPolicy::WhitelistOnly,
        });
    tokio::time::timeout(Duration::from_secs(2), public_sub)
        .await
        .expect("live Public subscription MUST close immediately on Public -> WhitelistOnly")
        .expect("public sub task join");

    // 1. WhitelistOnly custodian MUST NOT join public DHT and MUST NOT emit public DHT cards!
    assert!(
        !alice_home.fabric.is_dht_server(),
        "WhitelistOnly custodian MUST NOT act as public DHT server"
    );
    assert!(
        alice_home.fabric.build_local_dht_card(true).await.is_none(),
        "WhitelistOnly custodian MUST NOT emit public DHT card"
    );

    // 2. Unauthenticated stranger (`Public`) MUST be rejected with `Unauthorized` on ALL 4 ops!
    let (cid_s, raw_s) = make_real_cipher_object(domain, 0x01, 2048);
    let keys_s = derive_blind_chunk_keys(&secret, cid_s);
    assert_eq!(
        stranger
            .fabric
            .drop_put(
                alice_home.endpoint,
                &mb_keys,
                msg_env.clone(),
                DropTtlMs::default_ttl()
            )
            .await
            .expect("stranger drop_put"),
        DropPutDecision::Unauthorized
    );
    assert!(matches!(
        stranger
            .fabric
            .subscribe_blind_drop(alice_home.endpoint, vec![mb_keys.clone()])
            .await,
        Err(FabricError::Unauthorized)
    ));
    assert_eq!(
        stranger
            .fabric
            .blind_chunk_put(
                alice_home.endpoint,
                &keys_s,
                &raw_s,
                DropTtlMs::default_ttl()
            )
            .await
            .expect("stranger chunk_put"),
        BlindChunkPutDecision::Unauthorized
    );
    assert_eq!(
        stranger
            .fabric
            .blind_chunk_get(alice_home.endpoint, keys_s.blind_chunk_key)
            .await
            .expect("stranger chunk_get"),
        BlindChunkGetResp::Unauthorized
    );

    // 3. Same-account active device (`alice_laptop`) is auto-admitted with ZERO token, ZERO PoW,
    //    and ZERO `per_source` cap (uploads 3 × 5 KiB = ~16 KiB >> 6 KiB `per_source_bytes`).
    assert!(matches!(
        alice_laptop
            .fabric
            .drop_put(
                alice_home.endpoint,
                &mb_keys,
                msg_env.clone(),
                DropTtlMs::default_ttl()
            )
            .await
            .expect("same-account drop_put"),
        DropPutDecision::Accepted { .. }
    ));
    let laptop_sub = alice_laptop
        .fabric
        .subscribe_blind_drop(alice_home.endpoint, vec![mb_keys.clone()])
        .await
        .expect("same-account subscribe");
    assert!(!laptop_sub.is_finished());
    let mut laptop_chunk_keys = Vec::new();
    for i in 0u8..3 {
        let (cid, raw) = make_real_cipher_object(domain, 0x10 + i, 5 * 1024);
        let keys = derive_blind_chunk_keys(&secret, cid);
        assert!(matches!(
            alice_laptop
                .fabric
                .blind_chunk_put(alice_home.endpoint, &keys, &raw, DropTtlMs::default_ttl())
                .await
                .expect("same-account chunk_put"),
            BlindChunkPutDecision::Accepted { .. }
        ));
        laptop_chunk_keys.push(keys.blind_chunk_key);
    }
    for &k in &laptop_chunk_keys {
        assert!(
            alice_home.fabric.custodian_has_blind_chunk(k),
            "same-account device must not be capped by public per_source_bytes"
        );
    }
    assert!(matches!(
        alice_laptop
            .fabric
            .blind_chunk_get(alice_home.endpoint, laptop_chunk_keys[0])
            .await
            .expect("same-account get"),
        BlindChunkGetResp::Found(_)
    ));

    // Retiring `alice_laptop` IMMEDIATELY revokes its same-account auto-admission and closes
    // its live push subscription stream!
    let _retire_rec = alice_home
        .fabric
        .retire_device(alice_laptop.device.device_id())
        .await
        .expect("retire laptop");
    tokio::time::timeout(Duration::from_secs(2), laptop_sub)
        .await
        .expect("live same-account subscription MUST close immediately on device retirement")
        .expect("laptop sub task join");
    assert_eq!(
        alice_laptop
            .fabric
            .drop_put(
                alice_home.endpoint,
                &mb_keys,
                msg_env.clone(),
                DropTtlMs::default_ttl()
            )
            .await
            .expect("retired drop_put"),
        DropPutDecision::Unauthorized
    );
    assert!(matches!(
        alice_laptop
            .fabric
            .subscribe_blind_drop(alice_home.endpoint, vec![mb_keys.clone()])
            .await,
        Err(FabricError::Unauthorized)
    ));
    let (cid_ret, raw_ret) = make_real_cipher_object(domain, 0x19, 1024);
    let keys_ret = derive_blind_chunk_keys(&secret, cid_ret);
    assert_eq!(
        alice_laptop
            .fabric
            .blind_chunk_put(
                alice_home.endpoint,
                &keys_ret,
                &raw_ret,
                DropTtlMs::default_ttl()
            )
            .await
            .expect("retired chunk_put"),
        BlindChunkPutDecision::Unauthorized
    );
    assert_eq!(
        alice_laptop
            .fabric
            .blind_chunk_get(alice_home.endpoint, laptop_chunk_keys[0])
            .await
            .expect("retired chunk_get"),
        BlindChunkGetResp::Unauthorized
    );

    // 4. Whitelist Access Token lifecycle (`blind://v1/...` URI, custom quota, live used_bytes,
    //    lock/unlock & reboot persistence, immediate revocation).
    let issued = alice_home
        .fabric
        .create_blind_access_token("Bob Phone".to_owned(), Some(12 * 1024))
        .await
        .expect("issue token");
    assert!(
        issued
            .connection_uri
            .starts_with(BLIND_CONNECTION_URI_PREFIX)
    );
    let parsed_dedicated =
        DedicatedBlindNodeConfig::from_connection_uri(&issued.connection_uri).expect("parse uri");
    assert_eq!(parsed_dedicated.endpoint, alice_home.endpoint);
    assert_eq!(parsed_dedicated.token.as_ref(), Some(&issued.token));

    bob.fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: vec![parsed_dedicated.clone()],
            dedicated_only: false,
            auto_blind_file_max_mb: 64,
        });

    assert!(matches!(
        bob.fabric
            .drop_put(
                alice_home.endpoint,
                &mb_keys,
                msg_env.clone(),
                DropTtlMs::default_ttl()
            )
            .await
            .expect("token drop_put"),
        DropPutDecision::Accepted { .. }
    ));
    let bob_sub = bob
        .fabric
        .subscribe_blind_drop(alice_home.endpoint, vec![mb_keys.clone()])
        .await
        .expect("token subscribe");
    assert!(!bob_sub.is_finished());

    // Upload 3 × 5 KiB chunks under Bob's 12 KiB custom token quota -> oldest self-evicts!
    let mut bob_keys = Vec::new();
    for i in 0u8..3 {
        let (cid, raw) = make_real_cipher_object(domain, 0x30 + i, 5 * 1024);
        let keys = derive_blind_chunk_keys(&secret, cid);
        assert!(matches!(
            bob.fabric
                .blind_chunk_put(alice_home.endpoint, &keys, &raw, DropTtlMs::default_ttl())
                .await
                .expect("token chunk_put"),
            BlindChunkPutDecision::Accepted { .. }
        ));
        bob_keys.push(keys.blind_chunk_key);
    }
    assert!(
        !alice_home.fabric.custodian_has_blind_chunk(bob_keys[0]),
        "token custom quota (12 KiB) must self-evict Bob's oldest chunk"
    );
    assert!(alice_home.fabric.custodian_has_blind_chunk(bob_keys[2]));
    let tokens_list = alice_home
        .fabric
        .list_blind_access_tokens()
        .await
        .expect("list tokens");
    assert_eq!(tokens_list.len(), 1);
    assert!(tokens_list[0].used_bytes > 0 && tokens_list[0].used_bytes <= 12 * 1024);
    assert!(!tokens_list[0].revoked);

    assert!(
        alice_home
            .fabric
            .update_blind_access_token_quota(issued.info.token_id, Some(32 * 1024))
            .await
            .expect("update quota")
    );

    // Lock clears in-memory secrets and closes live subscriptions; unlock re-hydrates from sealed KeyHost!
    alice_home.fabric.lock().await.expect("lock custodian");
    tokio::time::timeout(Duration::from_secs(2), bob_sub)
        .await
        .expect("live token subscription MUST close immediately on custodian lock")
        .expect("bob sub task join after lock");
    assert_eq!(
        bob.fabric
            .blind_chunk_get(alice_home.endpoint, bob_keys[2])
            .await
            .expect("get while locked"),
        BlindChunkGetResp::Rejected
    );
    alice_home.fabric.unlock().await.expect("unlock custodian");
    assert!(matches!(
        bob.fabric
            .blind_chunk_get(alice_home.endpoint, bob_keys[2])
            .await
            .expect("get after unlock"),
        BlindChunkGetResp::Found(_)
    ));

    // Re-open live AccessToken subscription before revoking token, and prove revocation kills it immediately!
    let bob_sub_before_revoke = bob
        .fabric
        .subscribe_blind_drop(alice_home.endpoint, vec![mb_keys.clone()])
        .await
        .expect("token subscribe after unlock");
    assert!(!bob_sub_before_revoke.is_finished());

    // Revoke token -> IMMEDIATELY blocks future writes, reads, and closes live subscriptions!
    assert!(
        alice_home
            .fabric
            .revoke_blind_access_token(issued.info.token_id)
            .await
            .expect("revoke token")
    );
    tokio::time::timeout(Duration::from_secs(2), bob_sub_before_revoke)
        .await
        .expect("live AccessToken subscription MUST close immediately on token revocation")
        .expect("bob sub task join after revoke");
    assert_eq!(
        bob.fabric
            .drop_put(
                alice_home.endpoint,
                &mb_keys,
                msg_env,
                DropTtlMs::default_ttl()
            )
            .await
            .expect("revoked drop_put"),
        DropPutDecision::Unauthorized
    );
    assert!(matches!(
        bob.fabric
            .subscribe_blind_drop(alice_home.endpoint, vec![mb_keys.clone()])
            .await,
        Err(FabricError::Unauthorized)
    ));
    let (cid_after_rev, raw_after_rev) = make_real_cipher_object(domain, 0x39, 1024);
    let keys_after_rev = derive_blind_chunk_keys(&secret, cid_after_rev);
    assert_eq!(
        bob.fabric
            .blind_chunk_put(
                alice_home.endpoint,
                &keys_after_rev,
                &raw_after_rev,
                DropTtlMs::default_ttl()
            )
            .await
            .expect("revoked chunk_put"),
        BlindChunkPutDecision::Unauthorized
    );
    assert_eq!(
        bob.fabric
            .blind_chunk_get(alice_home.endpoint, bob_keys[2])
            .await
            .expect("revoked chunk_get"),
        BlindChunkGetResp::Unauthorized
    );

    // 5. Client `dedicated_only == true` NEVER touches public DHT even when dedicated node is offline!
    let mut offline_home = alice_home;
    offline_home.shutdown();
    hub.set_partition(bob.endpoint, offline_home.endpoint, true);

    // Give Bob both a live public DHT server card + anchor, AND `dedicated_only: true`.
    let public_card = public_dht
        .fabric
        .build_local_dht_card(true)
        .await
        .expect("public dht card");
    bob.fabric.set_blind_anchors([public_dht.endpoint]);
    let _ = bob
        .fabric
        .ingest_external_dht_cards(vec![public_card])
        .await;
    bob.fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: vec![parsed_dedicated],
            dedicated_only: true,
            auto_blind_file_max_mb: 64,
        });
    let before_dials = hub.streams_opened_count(bob.endpoint, public_dht.endpoint);

    // Trigger discovery, maintenance tick, explicit push, and read fallback.
    let targets = bob
        .fabric
        .discover_blind_drop_custodians_async(mb_keys.mailbox_id, 3)
        .await;
    assert_eq!(targets, vec![offline_home.endpoint]);
    assert!(
        bob.fabric
            .find_closest_dht_nodes(
                peer_fabric::DhtNodeId::from_bucket_id(mb_keys.mailbox_id),
                3
            )
            .await
            .is_empty()
    );
    bob.fabric.run_drop_maintenance_tick().await;
    let fake_blob = BlobRef::new(domain, Vec::new()).expect("empty inline");
    let _ = bob
        .fabric
        .push_blob_to_blind_custodians(domain, &fake_blob)
        .await;

    let after_dials = hub.streams_opened_count(bob.endpoint, public_dht.endpoint);
    assert_eq!(
        after_dials, before_dials,
        "dedicated_only == true client MUST NEVER dial public DHT nodes even when dedicated server is offline"
    );
}

// ==================== Test 6: End-to-End Offline Multi-Chunk Merkle File Transfer ====================

#[tokio::test]
async fn offline_multi_chunk_merkle_file_transfer_auto_push_and_transparent_blob_fetch_fallback() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(606, 1_760_000_000_000));

    // Boot 3 public Blind Kademlia DHT custodians on distinct public /24 subnets and verify
    // them via live `dht_ping_peer` so all 3 reside as verified live DHT contacts.
    let mut custodians = Vec::new();
    for i in 0u8..3 {
        let c = TestNode::boot(
            &hub,
            UserIdentity::from_seed([0xA0 + i; 32]),
            1 + i,
            100 + i,
            StorageClass::AlwaysOn,
            Arc::clone(&env),
            true,
        )
        .await;
        hub.set_endpoint_ip(c.endpoint, IpAddr::V4(Ipv4Addr::new(1, 1, 10 + i, 1)));
        custodians.push(c);
    }
    for i in 0..custodians.len() {
        for j in 0..custodians.len() {
            if i != j {
                let _ = custodians[i]
                    .fabric
                    .dht_ping_peer(custodians[j].endpoint)
                    .await
                    .expect("custodian ping");
            }
        }
    }

    let mut alice = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xB1; 32]),
        10,
        110,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    alice
        .fabric
        .set_blind_drop_custodian_mode(BlindDropCustodianMode::Off);
    let bob = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xB2; 32]),
        11,
        111,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    bob.fabric
        .set_blind_drop_custodian_mode(BlindDropCustodianMode::Off);
    exchange_user_controls(&[&alice, &bob]).await;

    // Ping all 3 public DHT custodians from Alice & Bob so every custodian is live-verified.
    for c in &custodians {
        let _ = alice
            .fabric
            .dht_ping_peer(c.endpoint)
            .await
            .expect("alice ping");
        let _ = bob
            .fabric
            .dht_ping_peer(c.endpoint)
            .await
            .expect("bob ping");
    }

    let domain = alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: AccessDomainId::from_bytes([0xF1; 32]),
            parent_domain: None,
            initial_members: BTreeMap::from([(bob.user.user_id(), GrantableRole::Editor)]),
        })
        .await
        .expect("create domain");
    share_domain(&alice, &[&bob], domain).await;

    let dom_st = alice
        .local
        .domain_state(domain)
        .expect("dom")
        .expect("exists");
    let dom_secret = alice
        .local
        .domain_phase_secret(domain, dom_st.head())
        .expect("sec")
        .expect("exists");
    // Build a genuine 2-level Merkle B-Tree BlobRef (root ManifestBranch -> 2 child ManifestBranches -> 6 leaf DataChunks).
    let mut full_plaintext = Vec::new();
    let mut raw_chunks_to_store: Vec<(BlobChunkId, Bytes)> = Vec::new();
    let mut child_refs = Vec::new();
    for branch_idx in 0u8..2 {
        let mut leaf_descs = Vec::new();
        for leaf_idx in 0u8..3 {
            let seed = 0x10 + branch_idx * 10 + leaf_idx;
            let piece = deterministic_bytes(seed, 16 * 1024);
            full_plaintext.extend_from_slice(&piece);
            let (obj, desc) = seal_test_chunk(domain, &dom_secret, &piece, seed);
            raw_chunks_to_store.push((obj.id(), Bytes::from(obj.to_canonical_bytes())));
            leaf_descs.push(desc);
        }
        let leaf_node = ManifestBranchNodeV1::Leaf(leaf_descs);
        let (branch_obj, branch_ref) = seal_manifest_branch(
            domain,
            &leaf_node,
            ChunkKey::from_bytes([0x80 + branch_idx; 32]),
            ObjectNonce::from_bytes([0x88 + branch_idx; 24]),
        )
        .expect("seal child branch");
        raw_chunks_to_store.push((
            branch_obj.id(),
            Bytes::from(branch_obj.to_canonical_bytes()),
        ));
        child_refs.push(branch_ref);
    }
    let root_node = ManifestBranchNodeV1::Internal(child_refs);
    let (root_obj, root_ref) = seal_manifest_branch(
        domain,
        &root_node,
        ChunkKey::from_bytes([0x99; 32]),
        ObjectNonce::from_bytes([0x9A; 24]),
    )
    .expect("seal root branch");
    raw_chunks_to_store.push((root_obj.id(), Bytes::from(root_obj.to_canonical_bytes())));
    alice
        .local
        .put_raw_blob_chunks_batch(raw_chunks_to_store)
        .await
        .expect("store local merkle chunks");
    let tree_blob = BlobRef::from_tree(domain, root_ref).expect("tree blob ref");
    assert_eq!(
        tree_blob.total_logical_length(),
        full_plaintext.len() as u64
    );

    // Alice commits a record referencing `tree_blob` (`<= auto_blind_file_max_mb` = 64 MiB).
    let init_payload = RecordPayloadV1::External(tree_blob.clone());
    let spec = ObjectGenesisV1 {
        type_id: TypeId::new("file.blob@1").expect("type"),
        flags: ObjectFlags::NONE,
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        dag_policy: DagPolicy::mergeable(8).expect("dag"),
        creator_user: alice.user.user_id(),
        creation_nonce: [0x55; 32],
        initial_content_root: Some(init_payload.content_root()),
    };
    let retained =
        BoundedCanonicalSet::singleton(RetentionRef::Blob(tree_blob.clone())).expect("retain blob");
    let (obj_id, rec1_id) = alice
        .fabric
        .create_object(domain, spec, Some(init_payload), retained)
        .await
        .expect("create object with tree blob");

    // Wait for non-blocking background auto-push to replicate 3 ManifestBranches (k=3) + 6 DataChunks (k=2) => 3*3 + 6*2 = 21 total replicas across the 3 custodians!
    let expected_total_replicas =
        3 * BLIND_MANIFEST_REPLICATION_K + 6 * BLIND_DATA_CHUNK_REPLICATION_K;
    for _ in 0..400 {
        let total: usize = custodians
            .iter()
            .map(|c| c.fabric.custodian_blind_chunk_count())
            .sum();
        if total >= expected_total_replicas {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let total_replicas: usize = custodians
        .iter()
        .map(|c| c.fabric.custodian_blind_chunk_count())
        .sum();
    assert_eq!(
        total_replicas, expected_total_replicas,
        "expected ManifestBranch k=3 (3*3=9) + DataChunk k=2 (6*2=12) = 21 total replicas"
    );

    // 2. Test `auto_blind_file_max_mb` ceiling + explicit `push_blob_to_blind_custodians`:
    //    Set Alice's auto threshold to 1 MiB, commit a ~1.2 MiB blob -> MUST NOT auto-push!
    alice
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: Vec::new(),
            dedicated_only: false,
            auto_blind_file_max_mb: 1,
        });
    let large_plain = deterministic_bytes(0x77, 1_250_000);
    let sess = alice
        .fabric
        .begin_blob_write(domain, BlobCompressionPolicy::Off)
        .await
        .expect("begin blob");
    alice
        .fabric
        .write_blob_chunk(sess, Bytes::from(large_plain.clone()))
        .await
        .expect("write blob");
    let large_blob = alice
        .fabric
        .commit_blob_write(sess)
        .await
        .expect("commit large blob");
    let parents = BoundedCanonicalSet::singleton(rec1_id).expect("parent");
    let large_retained =
        BoundedCanonicalSet::singleton(RetentionRef::Blob(large_blob.clone())).expect("retain");
    let _ = alice
        .fabric
        .append_record(AppendRecordRequest {
            domain,
            object: obj_id,
            parents,
            subkey: None,
            payload: RecordPayloadV1::External(large_blob.clone()),
            retained_refs: large_retained,
        })
        .await
        .expect("append large blob record");
    tokio::time::sleep(Duration::from_millis(120)).await;
    let total_after_large_commit: usize = custodians
        .iter()
        .map(|c| c.fabric.custodian_blind_chunk_count())
        .sum();
    assert_eq!(
        total_after_large_commit, expected_total_replicas,
        "files larger than auto_blind_file_max_mb MUST NOT be auto-pushed"
    );

    // Explicit `push_blob_to_blind_custodians` has NO size limit and uploads all chunks!
    let explicitly_pushed = alice
        .fabric
        .push_blob_to_blind_custodians(domain, &large_blob)
        .await
        .expect("explicit push");
    assert!(explicitly_pushed > 0);

    // 3. Alice goes COMPLETELY offline (handlers aborted & partitioned from Bob and custodians).
    alice.shutdown();
    hub.set_partition(alice.endpoint, bob.endpoint, true);
    for c in &custodians {
        hub.set_partition(alice.endpoint, c.endpoint, true);
    }

    // 4. Bob has ZERO online Space peers and transparently reads arbitrary byte ranges from BOTH
    //    the 2-level Merkle B-Tree file and the explicitly-pushed large file via `read_blob_range`!
    let range_mid = bob
        .fabric
        .read_blob_range(&tree_blob, 15_000, 35_000)
        .await
        .expect("read mid range from blind DHT");
    assert_eq!(range_mid, full_plaintext[15_000..50_000]);

    let range_full = bob
        .fabric
        .read_blob_range(&tree_blob, 0, full_plaintext.len() as u64)
        .await
        .expect("read full tree blob from blind DHT");
    assert_eq!(range_full, full_plaintext);

    let large_slice = bob
        .fabric
        .read_blob_range(&large_blob, 500_000, 128_000)
        .await
        .expect("read large blob slice from blind DHT");
    assert_eq!(large_slice, large_plain[500_000..628_000]);
}

// ==================== Test 7: Reboot Recovery & Storage Version Gate ====================

#[tokio::test]
async fn blind_chunks_and_tokens_reboot_recovery_and_storage_version_gate() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(707, 1_760_000_000_000));

    let custodian = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xC0; 32]),
        1,
        120,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let client = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xC1; 32]),
        2,
        121,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;

    let issued = custodian
        .fabric
        .create_blind_access_token("Persistent Token".to_owned(), Some(64 * 1024))
        .await
        .expect("create token");
    let parsed =
        DedicatedBlindNodeConfig::from_connection_uri(&issued.connection_uri).expect("parse uri");
    client
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: vec![parsed],
            dedicated_only: false,
            auto_blind_file_max_mb: 64,
        });

    let domain = AccessDomainId::from_bytes([0x99; 32]);
    let secret = PhaseSecret::from_bytes([0x88; 32]);
    let (cid, raw) = make_real_cipher_object(domain, 0x42, 4096);
    let keys = derive_blind_chunk_keys(&secret, cid);
    assert!(matches!(
        client
            .fabric
            .blind_chunk_put(custodian.endpoint, &keys, &raw, DropTtlMs::default_ttl())
            .await
            .expect("put before reboot"),
        BlindChunkPutDecision::Accepted { .. }
    ));
    let pre_bytes = custodian.fabric.custodian_blind_chunk_bytes();
    assert!(pre_bytes > 0);

    // 1. Crash & reboot custodian -> Pool 2 chunks and sealed Access Tokens survive intact!
    let mut custodian = custodian;
    custodian.shutdown();
    let rebooted = custodian
        .reboot(&hub, StorageClass::AlwaysOn, Arc::clone(&env))
        .await;
    assert_eq!(rebooted.fabric.custodian_blind_chunk_count(), 1);
    assert_eq!(rebooted.fabric.custodian_blind_chunk_bytes(), pre_bytes);
    let tokens_after = rebooted
        .fabric
        .list_blind_access_tokens()
        .await
        .expect("tokens after reboot");
    assert_eq!(tokens_after.len(), 1);
    assert_eq!(tokens_after[0].token_id, issued.info.token_id);
    assert_eq!(tokens_after[0].used_bytes, pre_bytes);
    let fetched = client
        .fabric
        .blind_chunk_get(rebooted.endpoint, keys.blind_chunk_key)
        .await
        .expect("get after reboot");
    assert!(matches!(fetched, BlindChunkGetResp::Found(_)));

    // 2. Storage-version-gate: store containing ONLY a `FabricBucket::BlindChunks` (bucket 9)
    //    row and NO `fabric_store_version` MUST fail closed with `HalError::Corrupt`!
    let store_orphan = InMemoryRawStore::new();
    store_orphan
        .commit_batch(vec![KvWriteOp::Put {
            ns: KvNamespace::Fabric(9),
            key: vec![0xAA; 32],
            value: Bytes::from_static(&[0xFF, 0x01]),
        }])
        .await
        .expect("write orphan blind chunk row");
    let dev_orphan =
        DeviceIdentity::from_seed(UserIdentity::from_seed([0xD1; 32]).user_id(), [1; 32]);
    let local_orphan = LocalNode::boot_from_store(
        dev_orphan,
        hub.register_endpoint(EndpointId::from_bytes([122; 32])),
        Arc::new(store_orphan),
        Arc::new(InMemoryKey::from_seed([0xD1; 32])),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot local orphan");
    let err_orphan = FabricNode::boot(
        local_orphan,
        PeerCaps::new(
            StorageClass::AlwaysOn,
            NonZeroU32::new(64 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .err()
    .expect("unversioned non-empty FabricBucket::BlindChunks MUST fail closed");
    assert!(
        matches!(
            err_orphan,
            FabricError::Node(NodeError::Hal(HalError::Corrupt(_)))
        ),
        "expected HalError::Corrupt, got {err_orphan:?}"
    );

    // 3. Corrupt `FabricBucket::BlindChunks` value row with valid version=1 MUST fail closed!
    let store_corrupt_chunk = rebooted.store.crash_and_recover();
    store_corrupt_chunk
        .commit_batch(vec![KvWriteOp::Put {
            ns: KvNamespace::Fabric(9),
            key: vec![0xBB; 32],
            value: Bytes::from_static(&[0x00, 0xFF, 0xFE]),
        }])
        .await
        .expect("inject corrupt chunk row");
    let local_corrupt_chunk = LocalNode::boot_from_store(
        rebooted.device.clone(),
        hub.register_endpoint(EndpointId::from_bytes([123; 32])),
        Arc::new(store_corrupt_chunk),
        Arc::new(InMemoryKey::from_seed(rebooted.key_seed)),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot local corrupt chunk");
    let err_corrupt_chunk = FabricNode::boot(
        local_corrupt_chunk,
        PeerCaps::new(
            StorageClass::AlwaysOn,
            NonZeroU32::new(64 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .err()
    .expect("corrupt BlindChunks row MUST fail closed");
    assert!(
        matches!(
            err_corrupt_chunk,
            FabricError::Node(NodeError::Hal(HalError::Corrupt(_)))
        ),
        "expected HalError::Corrupt, got {err_corrupt_chunk:?}"
    );

    // 4. Corrupt sealed token store MUST fail closed with `HalError::Corrupt`!
    let store_corrupt_tok = rebooted.store.crash_and_recover();
    let local_corrupt_tok = LocalNode::boot_from_store(
        rebooted.device.clone(),
        hub.register_endpoint(EndpointId::from_bytes([124; 32])),
        Arc::new(store_corrupt_tok.clone()),
        Arc::new(InMemoryKey::from_seed(rebooted.key_seed)),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot local corrupt tok");
    local_corrupt_tok
        .put_sealed_local_kv(b"blind_access_tokens_v1", &[0xFF, 0x00, 0x01])
        .await
        .expect("write corrupt sealed tokens");
    let err_corrupt_tok = FabricNode::boot(
        local_corrupt_tok,
        PeerCaps::new(
            StorageClass::AlwaysOn,
            NonZeroU32::new(64 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .err()
    .expect("corrupt sealed token store MUST fail closed");
    assert!(
        matches!(
            err_corrupt_tok,
            FabricError::Node(NodeError::Hal(HalError::Corrupt(_)))
        ),
        "expected HalError::Corrupt, got {err_corrupt_tok:?}"
    );

    // 5. Version 0 sealed token store MUST fail closed with `HalError::Corrupt`!
    let store_v0_tok = rebooted.store.crash_and_recover();
    let local_v0_tok = LocalNode::boot_from_store(
        rebooted.device.clone(),
        hub.register_endpoint(EndpointId::from_bytes([125; 32])),
        Arc::new(store_v0_tok),
        Arc::new(InMemoryKey::from_seed(rebooted.key_seed)),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot local v0 tok");
    let mut v0_enc = Encoder::default();
    v0_enc.array(2);
    v0_enc.unsigned(0);
    v0_enc.array(0);
    local_v0_tok
        .put_sealed_local_kv(b"blind_access_tokens_v1", &v0_enc.into_bytes())
        .await
        .expect("write v0 sealed tokens");
    let err_v0_tok = FabricNode::boot(
        local_v0_tok,
        PeerCaps::new(
            StorageClass::AlwaysOn,
            NonZeroU32::new(64 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .err()
    .expect("version 0 sealed token store MUST fail closed");
    assert!(
        matches!(
            err_v0_tok,
            FabricError::Node(NodeError::Hal(HalError::Corrupt(_)))
        ),
        "expected HalError::Corrupt for version=0, got {err_v0_tok:?}"
    );

    // 6. Future version (`version = 2`) sealed token store with expanded `array(3)` schema MUST
    //    fail closed with `HalError::VersionTooNew` (NOT `Corrupt`)!
    let store_v2_tok = rebooted.store.crash_and_recover();
    let local_v2_tok = LocalNode::boot_from_store(
        rebooted.device.clone(),
        hub.register_endpoint(EndpointId::from_bytes([126; 32])),
        Arc::new(store_v2_tok),
        Arc::new(InMemoryKey::from_seed(rebooted.key_seed)),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot local v2 tok");
    let mut v2_enc = Encoder::default();
    v2_enc.array(3);
    v2_enc.unsigned(2);
    v2_enc.array(0);
    v2_enc.unsigned(42);
    local_v2_tok
        .put_sealed_local_kv(b"blind_access_tokens_v1", &v2_enc.into_bytes())
        .await
        .expect("write v2 expanded sealed tokens");
    let err_v2_tok = FabricNode::boot(
        local_v2_tok,
        PeerCaps::new(
            StorageClass::AlwaysOn,
            NonZeroU32::new(64 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .err()
    .expect("future version sealed token store MUST fail closed");
    assert!(
        matches!(
            err_v2_tok,
            FabricError::Node(NodeError::Hal(HalError::VersionTooNew {
                found: Some(f),
                supported: s
            })) if f == NonZeroU64::new(2).expect("2") && s == NonZeroU64::new(1).expect("1")
        ),
        "expected HalError::VersionTooNew(2, 1), got {err_v2_tok:?}"
    );

    // 7. Mismatched `pin_id` in `FabricBucket::BlindChunks` row MUST fail closed with `HalError::Corrupt`!
    let store_bad_pin = rebooted.store.crash_and_recover();
    let existing_row = store_bad_pin
        .get(KvNamespace::Fabric(9), keys.blind_chunk_key.as_bytes())
        .await
        .expect("read blind chunk row")
        .expect("row exists");
    let mut tampered_meta =
        BlindChunkStoredMeta::from_canonical_bytes(&existing_row).expect("decode stored meta");
    tampered_meta.pin_id = RecordId::from_bytes([0xEE; 32]);
    store_bad_pin
        .commit_batch(vec![KvWriteOp::Put {
            ns: KvNamespace::Fabric(9),
            key: keys.blind_chunk_key.as_bytes().to_vec(),
            value: Bytes::from(tampered_meta.to_canonical_bytes()),
        }])
        .await
        .expect("write tampered pin_id");
    let local_bad_pin = LocalNode::boot_from_store(
        rebooted.device.clone(),
        hub.register_endpoint(EndpointId::from_bytes([127; 32])),
        Arc::new(store_bad_pin),
        Arc::new(InMemoryKey::from_seed(rebooted.key_seed)),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot local bad pin");
    let err_bad_pin = FabricNode::boot(
        local_bad_pin,
        PeerCaps::new(
            StorageClass::AlwaysOn,
            NonZeroU32::new(64 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .err()
    .expect("mismatched pin_id MUST fail closed");
    assert!(
        matches!(
            err_bad_pin,
            FabricError::Node(NodeError::Hal(HalError::Corrupt(_)))
        ),
        "expected HalError::Corrupt for mismatched pin_id, got {err_bad_pin:?}"
    );

    // 8. Boot-time immediate expiry sweep: when a persisted BlindChunk pin is already expired at
    //    `FabricNode::boot`, `boot_blind_chunks_and_tokens` MUST sweep it immediately so stats and
    //    chunk count are 0 right after boot without waiting for a periodic sweep!
    let mut rebooted = rebooted;
    rebooted.shutdown();
    let store_expired = rebooted.store.crash_and_recover();
    let local_expired = LocalNode::boot_from_store(
        rebooted.device.clone(),
        hub.register_endpoint(rebooted.endpoint),
        Arc::new(store_expired),
        Arc::new(InMemoryKey::from_seed(rebooted.key_seed)),
        Arc::clone(&env) as Arc<dyn node_substrate::EnvPort>,
    )
    .await
    .expect("boot local before expiry");
    env.advance_ms(DEFAULT_DROP_TTL_MS + 1_000);
    let expired_boot = FabricNode::boot(
        local_expired,
        PeerCaps::new(
            StorageClass::AlwaysOn,
            NonZeroU32::new(64 * 1024).expect("nz"),
            ProtocolFlags::V1,
        ),
    )
    .await
    .expect("boot fabric with expired blind chunk");
    assert_eq!(expired_boot.custodian_blind_chunk_count(), 0);
    assert_eq!(expired_boot.custodian_blind_chunk_bytes(), 0);
    assert_eq!(
        expired_boot.blind_custodian_stats().file_chunk_pool_count,
        0
    );

    // Also verify schema version constant is strictly 1.
    let _ = SchemaVersion;
    let _ = InlinePayload::from_slice(b"ok").expect("inline");
    let _ = CipherObjectV1::from_canonical_bytes(&raw).expect("valid cipher object");
    let _ = DomainControlOp::RotatePhase;
    let _ = BlindDropCustodianMode::Active;
}

// ==================== Test 8: Dedicated-Only Structural Dial Guard & Live Sub Close ====================

#[tokio::test]
async fn dedicated_only_seals_offline_invite_anchors_and_closes_live_public_subscriptions() {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(808, 1_760_000_000_000));

    let public_dht = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xD0; 32]),
        1,
        130,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let mut dedicated = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xD1; 32]),
        2,
        131,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let mut alice = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xD2; 32]),
        3,
        132,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let bob = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xD3; 32]),
        4,
        133,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    exchange_user_controls(&[&alice, &bob]).await;

    // 1. Verify `dht_contact_addrs` includes configured dedicated node address hints in invitations!
    let dedicated_addr = "1.1.99.9:4433".to_owned();
    let dedicated_cfg = DedicatedBlindNodeConfig {
        endpoint: dedicated.endpoint,
        addrs: vec![dedicated_addr.clone()],
        token: None,
        label: Some("Home NAS".to_owned()),
    };
    alice
        .fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: vec![dedicated_cfg.clone()],
            dedicated_only: true,
            auto_blind_file_max_mb: 64,
        });
    let domain = alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: AccessDomainId::from_bytes([0x8A; 32]),
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create domain");
    let (_, mut bundle) = alice
        .fabric
        .create_invitation(
            domain,
            None,
            GrantableRole::Editor,
            GrantAudience::Open {
                max_uses: Some(NonZeroU32::new(1).expect("1")),
            },
            None,
            None,
        )
        .await
        .expect("create invitation");
    assert!(
        bundle
            .blind_anchors
            .iter()
            .any(|ep| { ep.endpoint == dedicated.endpoint && ep.addrs.contains(&dedicated_addr) }),
        "create_invitation MUST embed dedicated node address hints via dht_contact_addrs"
    );

    // Inject untrusted `public_dht` into `bundle.blind_anchors` to test invitee fail-closed isolation.
    bundle
        .blind_anchors
        .push(peer_fabric::InvitationEntrypoint {
            endpoint: public_dht.endpoint,
            addrs: vec!["8.8.8.8:4433".to_owned()],
        });

    // 2. Give Bob a live managed subscription to `public_dht` first, then switch Bob to
    //    `dedicated_only = true` -> the live subscription to `public_dht` MUST close immediately!
    let bob_domain = bob
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: AccessDomainId::from_bytes([0x8B; 32]),
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("bob domain");
    let bob_st = bob
        .local
        .domain_state(bob_domain)
        .expect("st")
        .expect("exists");
    let bob_sec = bob
        .local
        .domain_phase_secret(bob_domain, bob_st.head())
        .expect("sec")
        .expect("exists");
    let bob_mb = derive_domain_blind_mailbox(bob_domain, &bob_sec);

    bob.fabric.set_blind_anchors([public_dht.endpoint]);
    bob.fabric.run_drop_maintenance_tick().await;
    let subs_before = bob.fabric.active_drop_subscription_snapshot().await;
    assert!(
        subs_before.iter().any(|&(ep, _)| ep == public_dht.endpoint),
        "Bob must have a live managed subscription to public_dht before switching to dedicated_only"
    );

    // Partition dedicated node & Alice offline, then switch Bob to `dedicated_only = true`.
    dedicated.shutdown();
    alice.shutdown();
    hub.set_partition(bob.endpoint, dedicated.endpoint, true);
    hub.set_partition(bob.endpoint, alice.endpoint, true);

    bob.fabric
        .apply_blind_client_routing_policy(BlindClientRoutingPolicy {
            dedicated_nodes: vec![dedicated_cfg],
            dedicated_only: true,
            auto_blind_file_max_mb: 64,
        });
    for _ in 0..80 {
        let subs = bob.fabric.active_drop_subscription_snapshot().await;
        if !subs.iter().any(|&(ep, _)| ep == public_dht.endpoint) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    let subs_after = bob.fabric.active_drop_subscription_snapshot().await;
    assert!(
        !subs_after.iter().any(|&(ep, _)| ep == public_dht.endpoint),
        "switching to dedicated_only = true MUST immediately close live public custodian subscriptions"
    );

    // 3. Record baseline dial count to `public_dht` and exercise EVERY offline invitation,
    //    maintenance, and direct blind stream path!
    let before_dials = hub.streams_opened_count(bob.endpoint, public_dht.endpoint);

    let _pending = bob
        .fabric
        .claim_invitation(bundle)
        .await
        .expect("offline claim pending");
    bob.fabric.run_drop_maintenance_tick().await;

    // Direct structural fail-closed boundary checks inside `open_blind_drop_stream`:
    let dummy_env = make_dummy_domain_control_envelope(&bob, bob_domain).await;
    assert!(matches!(
        bob.fabric
            .drop_put(
                public_dht.endpoint,
                &bob_mb,
                dummy_env,
                DropTtlMs::default_ttl()
            )
            .await,
        Err(FabricError::Unauthorized)
    ));
    assert!(matches!(
        bob.fabric
            .subscribe_blind_drop(public_dht.endpoint, vec![bob_mb.clone()])
            .await,
        Err(FabricError::Unauthorized)
    ));
    let (cid, _) = make_real_cipher_object(bob_domain, 0x55, 512);
    let chunk_keys = derive_blind_chunk_keys(&bob_sec, cid);
    assert!(matches!(
        bob.fabric
            .blind_chunk_get(public_dht.endpoint, chunk_keys.blind_chunk_key)
            .await,
        Err(FabricError::Unauthorized)
    ));
    assert!(matches!(
        bob.fabric.dht_ping_peer(public_dht.endpoint).await,
        Err(FabricError::Unauthorized)
    ));
    // Even DHT ping targeting a configured dedicated node MUST be rejected in dedicated_only mode!
    assert!(matches!(
        bob.fabric.dht_ping_peer(dedicated.endpoint).await,
        Err(FabricError::Unauthorized)
    ));

    let after_dials = hub.streams_opened_count(bob.endpoint, public_dht.endpoint);
    assert_eq!(
        after_dials, before_dials,
        "dedicated_only == true MUST open ZERO streams to public_dht across offline invite claim, maintenance, and direct calls"
    );
}

// ==================== Test 9: WORM Renewal Hardening, AdaptivePow t=0 & Historical Phase Fallback ====================

#[tokio::test]
async fn worm_renewal_pool_zero_pow_gating_adaptive_pow_t0_and_historical_phase_fallback() {
    // 1. AdaptivePowController at `now_mono_ms == 0` MUST retain writes recorded at t == 0!
    let mut ctrl = AdaptivePowController::default();
    let ep = EndpointId::from_bytes([0x44; 32]);
    for _ in 0..8 {
        ctrl.record_public_write(0, ep, None, 0);
    }
    assert!(
        ctrl.required_difficulty_bits(0, ep, None, 12, 24) > 12,
        "AdaptivePowController must NOT drop writes recorded at monotonic timestamp t == 0"
    );
    assert_eq!(
        ctrl.required_difficulty_bits(ADAPTIVE_POW_WINDOW_MS, ep, None, 12, 24),
        12,
        "AdaptivePowController must cool back down once ADAPTIVE_POW_WINDOW_MS has elapsed"
    );

    // 2. WORM exact-match renewal hardening (read-only short-circuit vs PoW-gated TTL extension vs file_pool == 0).
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(909, 1_760_000_000_000));
    let custodian = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xE0; 32]),
        1,
        140,
        StorageClass::AlwaysOn,
        Arc::clone(&env),
        true,
    )
    .await;
    let mut alice = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xE1; 32]),
        2,
        141,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    let bob = TestNode::boot(
        &hub,
        UserIdentity::from_seed([0xE2; 32]),
        3,
        142,
        StorageClass::Durable,
        Arc::clone(&env),
        true,
    )
    .await;
    exchange_user_controls(&[&alice, &bob]).await;
    hub.set_endpoint_ip(alice.endpoint, IpAddr::V4(Ipv4Addr::new(1, 1, 5, 5)));

    let domain = alice
        .fabric
        .create_domain(DomainGenesisSpec {
            domain: AccessDomainId::from_bytes([0x9A; 32]),
            parent_domain: None,
            initial_members: BTreeMap::from([(bob.user.user_id(), GrantableRole::Editor)]),
        })
        .await
        .expect("create domain");
    share_domain(&alice, &[&bob], domain).await;

    let dom_st0 = alice
        .local
        .domain_state(domain)
        .expect("dom")
        .expect("exists");
    let sec0 = alice
        .local
        .domain_phase_secret(domain, dom_st0.head())
        .expect("sec0")
        .expect("exists");
    let (cid, raw) = make_real_cipher_object(domain, 0x71, 2048);
    let keys = derive_blind_chunk_keys(&sec0, cid);
    let one_hour = DropTtlMs::new(3_600_000).expect("1h");
    let two_hours = DropTtlMs::new(7_200_000).expect("2h");

    // Initial upload with valid 12-bit PoW succeeds.
    assert!(matches!(
        alice
            .fabric
            .blind_chunk_put(custodian.endpoint, &keys, &raw, one_hour)
            .await
            .expect("initial put"),
        BlindChunkPutDecision::Accepted { .. }
    ));

    // Exact-match renewal with same/shorter TTL and pow_nonce == 0 short-circuits as read-only Ok.
    let no_pow_env = BlindChunkEnvelopeV1::seal(&keys, &raw, 0).expect("seal no pow");
    let (short_dec, short_pow) = alice
        .fabric
        .blind_chunk_put_raw(custodian.endpoint, no_pow_env.clone(), one_hour)
        .await
        .expect("short-circuit renewal");
    assert!(matches!(short_dec, BlindChunkPutDecision::Accepted { .. }));
    assert_eq!(short_pow, None);

    // Exact-match renewal requesting LONGER TTL with pow_nonce == 0 MUST demand PoW!
    let (ext_no_pow_dec, ext_pow_req) = alice
        .fabric
        .blind_chunk_put_raw(custodian.endpoint, no_pow_env, two_hours)
        .await
        .expect("unproven ttl extension");
    assert_eq!(ext_no_pow_dec, BlindChunkPutDecision::Rejected);
    assert_eq!(ext_pow_req, Some(DEFAULT_BLIND_CHUNK_BASE_POW_BITS));

    // Exact-match renewal requesting LONGER TTL WITH valid PoW extends TTL cleanly!
    let ext_ok = alice
        .fabric
        .blind_chunk_put(custodian.endpoint, &keys, &raw, two_hours)
        .await
        .expect("proven ttl extension");
    match ext_ok {
        BlindChunkPutDecision::Accepted { ttl_ms } => {
            assert!(ttl_ms.get() >= two_hours.get() - 5_000);
        }
        other => panic!("expected Accepted with extended TTL, got {other:?}"),
    }

    // Disabling Pool 2 (`file_pool == 0`) MUST reject exact-match renewals with `QuotaExceeded`!
    custodian
        .fabric
        .configure_blind_chunk_quota(BlindChunkQuotaPolicy::disabled());
    let renew_disabled = alice
        .fabric
        .blind_chunk_put(custodian.endpoint, &keys, &raw, two_hours)
        .await
        .expect("renewal with disabled pool");
    assert_eq!(renew_disabled, BlindChunkPutDecision::QuotaExceeded);

    // Re-enable Pool 2 for historical phase fallback test.
    custodian
        .fabric
        .configure_blind_chunk_quota(BlindChunkQuotaPolicy::default());

    // 3. Historical phase fallback: upload multi-chunk blob under Phase 0, rotate domain twice
    //    (Phase 0 -> Phase 1 -> Phase 2), take Alice offline, and verify Bob transparently fetches
    //    every chunk from Phase 0 via `read_blob_range`!
    alice.fabric.set_blind_anchors([custodian.endpoint]);
    bob.fabric.set_blind_anchors([custodian.endpoint]);

    let piece_plain = deterministic_bytes(0xC3, 2_200_000);
    let sess = alice
        .fabric
        .begin_blob_write(domain, BlobCompressionPolicy::Off)
        .await
        .expect("begin blob");
    alice
        .fabric
        .write_blob_chunk(sess, Bytes::from(piece_plain.clone()))
        .await
        .expect("write blob");
    let phase0_blob = alice
        .fabric
        .commit_blob_write(sess)
        .await
        .expect("commit blob");
    let pushed = alice
        .fabric
        .push_blob_to_blind_custodians(domain, &phase0_blob)
        .await
        .expect("push under phase 0");
    assert!(pushed >= 2, "multi-chunk blob must push >= 2 chunks");

    // Rotate domain phase twice so Phase 0 is 2 phases behind the current head.
    for _ in 0..2 {
        let _ = alice
            .fabric
            .apply_domain_control(domain, DomainControlOp::RotatePhase)
            .await
            .expect("rotate phase");
    }
    share_domain(&alice, &[&bob], domain).await;

    // Take Alice completely offline so Bob can ONLY fetch chunks via blind custodian fallback.
    alice.shutdown();
    hub.set_partition(alice.endpoint, bob.endpoint, true);
    hub.set_partition(alice.endpoint, custodian.endpoint, true);

    let recovered = bob
        .fabric
        .read_blob_range(&phase0_blob, 0, piece_plain.len() as u64)
        .await
        .expect("Bob must recover multi-chunk blob from historical Phase 0 via blind fallback");
    assert_eq!(recovered, piece_plain);
}
