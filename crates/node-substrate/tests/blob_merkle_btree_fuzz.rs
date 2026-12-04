//! Stateful fuzzing & adversarial security test suite for Merkle B-tree Blob manifests
//! (`BlobManifestV1::{Inline, Tree}`, `CipherKind::ManifestBranch`, constant-memory streaming
//! writer, O(log_128 N) random range reader, kind confusion, `NO_COMPRESSION`, and fail-closed GC).
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::num::NonZeroU32;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use node_substrate::hal::{
    HalError, HalFuture, KeyRange, KvNamespace, KvPage, KvWriteOp, PageCursor, RawStorePort,
};
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, BaseWritePolicy, BlobChunkId,
    BlobCompressionPolicy, BlobCompressionPreset, BlobManifestV1, BlobRef, BoundedCanonicalSet,
    ChunkDescriptor, ChunkKey, CipherHeaderV1, CipherKind, CipherObjectV1, DagPolicy,
    DeviceIdentity, DomainControlId, DomainControlRecordV1, DomainGenesisV1, DomainIndexKey,
    DomainTopology, EndpointId, GcStepOutcome, KernelError, LocalNode, MANIFEST_BRANCH_FANOUT,
    MAX_MERGEABLE_PARENTS, MAX_RETAINED_REFS_PER_RECORD, ManifestBranchNodeV1, ManifestBranchRef,
    ObjectFlags, ObjectGenesisV1, ObjectNonce, PhaseSecret, RecordContextV1, RecordPayloadV1,
    RecordPlaintextV1, RetentionRef, SignedRecordV1, SymmetricKey, TypeId, UserControlOp,
    UserControlRecordV1, UserIdentity, WireValue, WritePolicy, aead_encrypt, open_manifest_branch,
    seal_manifest_branch,
};
use replica_kernel::seal_chunk;

struct Rng(u64);
impl Rng {
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn next_usize(&mut self, bound: usize) -> usize {
        usize::try_from(self.next_u64() % (bound as u64)).expect("usize")
    }
}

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

struct CountingRawStore {
    inner: Arc<InMemoryRawStore>,
    blob_chunk_reads: AtomicU64,
}

impl CountingRawStore {
    fn new(inner: Arc<InMemoryRawStore>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            blob_chunk_reads: AtomicU64::new(0),
        })
    }

    fn reset_reads(&self) {
        self.blob_chunk_reads.store(0, Ordering::Relaxed);
    }

    fn reads(&self) -> u64 {
        self.blob_chunk_reads.load(Ordering::Relaxed)
    }
}

impl RawStorePort for CountingRawStore {
    fn commit_batch(&self, ops: Vec<KvWriteOp>) -> HalFuture<'_, Result<(), HalError>> {
        self.inner.commit_batch(ops)
    }
    fn flush_durable(&self) -> HalFuture<'_, Result<(), HalError>> {
        self.inner.flush_durable()
    }
    fn get(&self, ns: KvNamespace, key: &[u8]) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        self.inner.get(ns, key)
    }
    fn multi_get(
        &self,
        ns: KvNamespace,
        keys: &[Vec<u8>],
    ) -> HalFuture<'_, Result<Vec<Option<Bytes>>, HalError>> {
        self.inner.multi_get(ns, keys)
    }
    fn scan_range_dir(
        &self,
        ns: KvNamespace,
        range: KeyRange,
        direction: node_substrate::ScanDirection,
        cursor: Option<PageCursor>,
        limit: NonZeroU32,
    ) -> HalFuture<'_, Result<KvPage, HalError>> {
        self.inner
            .scan_range_dir(ns, range, direction, cursor, limit)
    }
    fn put_blob_chunk(&self, id: BlobChunkId, bytes: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        self.inner.put_blob_chunk(id, bytes)
    }
    fn get_blob_chunk(&self, id: BlobChunkId) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        self.blob_chunk_reads.fetch_add(1, Ordering::Relaxed);
        self.inner.get_blob_chunk(id)
    }
    fn has_blob_chunks(
        &self,
        ids: &[BlobChunkId],
    ) -> HalFuture<'_, Result<BTreeSet<BlobChunkId>, HalError>> {
        self.inner.has_blob_chunks(ids)
    }
    fn delete_blob_chunks(&self, ids: &[BlobChunkId]) -> HalFuture<'_, Result<(), HalError>> {
        self.inner.delete_blob_chunks(ids)
    }
    fn list_blob_chunk_ids(&self) -> HalFuture<'_, Result<Vec<BlobChunkId>, HalError>> {
        self.inner.list_blob_chunk_ids()
    }
}

async fn boot_node_with_domain(
    seed: u8,
) -> (
    Arc<LocalNode>,
    Arc<InMemoryRawStore>,
    Arc<CountingRawStore>,
    DeviceIdentity,
    AccessDomainId,
    DomainControlId,
    PhaseSecret,
) {
    let store = Arc::new(InMemoryRawStore::new());
    let counted_store = CountingRawStore::new(Arc::clone(&store));
    let key_port = Arc::new(InMemoryKey::from_seed([seed; 32]));
    let env = Arc::new(DeterministicEnv::new(
        u64::from(seed) + 10,
        1_700_000_000_000,
    ));
    let hub = InMemoryNetHub::new();
    let user = UserIdentity::from_seed([seed.wrapping_add(1); 32]);
    let dev = DeviceIdentity::from_seed(user.user_id(), [seed.wrapping_add(2); 32]);
    let ep = EndpointId::from_bytes([seed.wrapping_add(3); 32]);
    let net = hub.register_endpoint(ep);

    let node = LocalNode::boot_from_store(
        dev.clone(),
        net,
        Arc::clone(&counted_store) as Arc<dyn RawStorePort>,
        key_port,
        env,
    )
    .await
    .expect("boot node");

    let uc = UserControlRecordV1::sign_genesis(
        &user,
        UserControlOp::AuthorizeDevice {
            device: dev.device_id(),
            hpke_pubkey: dev.hpke_public_key(),
        },
    );
    node.apply_user_control(uc).await.expect("u_gen");

    let dom = AccessDomainId::from_bytes([seed.wrapping_add(20); 32]);
    let phase_secret = PhaseSecret::from_bytes([seed.wrapping_add(10); 32]);
    let d_gen = DomainControlRecordV1::sign_genesis(
        DomainGenesisV1 {
            domain: dom,
            topology: DomainTopology::Root,
            founder: user.user_id(),
        },
        BTreeMap::new(),
        node_substrate::derive_phase_secret_commit(dom, &phase_secret),
        None,
        &dev,
    );
    let phase_id = d_gen.control_id();
    let _ = node
        .apply_domain_control(d_gen)
        .await
        .expect("apply domain control");
    node.register_phase_secret(dom, phase_id, phase_secret.clone())
        .await
        .expect("register phase secret");

    (node, store, counted_store, dev, dom, phase_id, phase_secret)
}

fn make_object_with_blob(
    dev: &DeviceIdentity,
    dom: AccessDomainId,
    phase_id: DomainControlId,
    phase_secret: &PhaseSecret,
    flags: ObjectFlags,
    blob: BlobRef,
    salt: u8,
) -> SignedRecordV1 {
    let payload = RecordPayloadV1::External(blob.clone());
    let genesis = ObjectGenesisV1 {
        type_id: TypeId::new("sys.blobtest").expect("type id"),
        creator_user: dev.user_id(),
        dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dag"),
        write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
        flags,
        initial_content_root: Some(payload.content_root()),
        creation_nonce: [salt; 32],
    };
    let obj_id = genesis.derive_object_id(dom);
    let ctx = RecordContextV1 {
        domain: dom,
        object: obj_id,
        author: dev.device_ref(),
        policy_phase: phase_id,
        parents: BoundedCanonicalSet::<_, { MAX_MERGEABLE_PARENTS as usize }>::try_new(Vec::new())
            .expect("parents"),
    };
    let refs =
        BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(vec![RetentionRef::Blob(
            blob,
        )])
        .expect("refs");
    let pt = RecordPlaintextV1::genesis(genesis, Some(payload), refs).expect("plaintext");
    SignedRecordV1::seal_and_sign(
        ctx,
        &pt,
        phase_secret,
        ObjectNonce::from_bytes([salt.wrapping_add(1); 24]),
        dev,
    )
    .expect("seal record")
}

#[test]
fn streaming_merkle_btree_blob_sizes_random_ranges_and_compression_fuzz() {
    block_on(async {
        let (node, _store, counted_store, _dev, dom, _phase_id, _secret) =
            boot_node_with_domain(11).await;

        // 1. 0-byte blob stays Inline([]).
        let s0 = node
            .begin_blob_write(
                dom,
                BlobCompressionPolicy::Auto(BlobCompressionPreset::Fast),
            )
            .expect("begin 0");
        let (b0, l0) = node.commit_blob_write(s0).await.expect("commit 0");
        assert!(matches!(b0.manifest(), BlobManifestV1::Inline(v) if v.is_empty()));
        assert_eq!(
            node.read_blob_range(&b0, 0, 0).await.expect("read 0"),
            Vec::<u8>::new()
        );
        let _ = node.release_object_lease(l0);

        // 2. Small multi-chunk blob (<= 128 chunks) stays Inline.
        let s_small = node
            .begin_blob_write(
                dom,
                BlobCompressionPolicy::Auto(BlobCompressionPreset::Fast),
            )
            .expect("begin small");
        let mut small_data = Vec::with_capacity(6 * 1024 * 1024);
        for i in 0u8..6 {
            let mut block = vec![i.wrapping_mul(31); 1024 * 1024];
            block[..4].copy_from_slice(&u32::from(i).to_le_bytes());
            small_data.extend_from_slice(&block);
        }
        node.write_blob_chunk(s_small, &small_data)
            .await
            .expect("write small");
        let (b_small, l_small) = node.commit_blob_write(s_small).await.expect("commit small");
        assert!(matches!(b_small.manifest(), BlobManifestV1::Inline(_)));
        assert_eq!(b_small.total_logical_length(), small_data.len() as u64);
        assert_eq!(
            node.read_blob_range(&b_small, 123_456, 789_012)
                .await
                .expect("read small range"),
            small_data[123_456..(123_456 + 789_012)]
        );
        let _ = node.release_object_lease(l_small);

        // 3. Large streaming blob (> 128 FastCDC chunks) promotes to BlobManifestV1::Tree!
        // Stream 140 x 4 MiB = 560 MiB logical bytes of distinct compressible blocks so
        // FastCDC emits >= 140 chunks (exceeding MANIFEST_BRANCH_FANOUT = 128) while Zstd
        // shrinks storage to a few KB.
        let s_tree = node
            .begin_blob_write(
                dom,
                BlobCompressionPolicy::Auto(BlobCompressionPreset::Fast),
            )
            .expect("begin tree");
        let block_len = 4 * 1024 * 1024usize;
        let num_blocks = 140usize; // 560 MiB logical length -> >= 140 FastCDC chunks!
        let mut block_buf = vec![0u8; block_len];
        let mut block_tags: Vec<[u8; 8]> = Vec::with_capacity(num_blocks);
        let mut rng = Rng(0xDEADBEEF_CAFEBABE);
        for idx in 0..num_blocks {
            let tag = rng.next_u64().to_le_bytes();
            block_tags.push(tag);
            let idx_u32 = u32::try_from(idx).expect("idx u32");
            let fill_byte = (idx_u32.to_le_bytes()[0]).wrapping_mul(17).wrapping_add(3);
            block_buf.fill(fill_byte);
            for stripe in 0..16usize {
                let stripe_u32 = u32::try_from(stripe).expect("stripe u32");
                let off = stripe * (256 * 1024);
                block_buf[off..off + 8].copy_from_slice(&tag);
                block_buf[off + 8..off + 12].copy_from_slice(&idx_u32.to_le_bytes());
                block_buf[off + 12..off + 16].copy_from_slice(&stripe_u32.to_le_bytes());
            }
            node.write_blob_chunk(s_tree, &block_buf)
                .await
                .expect("write tree block");
        }
        let (b_tree, l_tree) = node.commit_blob_write(s_tree).await.expect("commit tree");
        let expected_total = (num_blocks * block_len) as u64;
        assert_eq!(b_tree.total_logical_length(), expected_total);
        let root = b_tree
            .tree_root()
            .expect("560 MiB stream MUST promote to BlobManifestV1::Tree");
        assert!(
            root.height() >= 2,
            "expected height >= 2, got {}",
            root.height()
        );
        assert!(
            b_tree.to_canonical_bytes().len() < 256,
            "Tree BlobRef wire encoding must stay O(1) compact"
        );

        // Random range reads across start, middle, cross-branch boundaries, and end!
        // Assert EVERY 16-byte range read performs O(log_128 N) store reads (<= 4 chunks: root + leaf + 1..=2 data chunks),
        // falsifying any regression to linear chunk/branch scanning across the 140+ chunks!
        let mut read_rng = Rng(0x1234_5678_9ABC_DEF0);
        for _ in 0..24 {
            let b_idx = read_rng.next_usize(num_blocks);
            let stripe = read_rng.next_usize(16);
            let b_idx_u32 = u32::try_from(b_idx).expect("b_idx u32");
            let stripe_u32 = u32::try_from(stripe).expect("stripe u32");
            let offset = (b_idx * block_len + stripe * (256 * 1024)) as u64;
            counted_store.reset_reads();
            let got = node
                .read_blob_range(&b_tree, offset, 16)
                .await
                .expect("read tree range");
            let chunk_io = counted_store.reads();
            assert!(
                chunk_io <= 4,
                "16-byte range read on height-2 Merkle B-tree did {chunk_io} chunk reads (expected <= 4)"
            );
            assert_eq!(&got[..8], &block_tags[b_idx]);
            assert_eq!(&got[8..12], &b_idx_u32.to_le_bytes());
            assert_eq!(&got[12..16], &stripe_u32.to_le_bytes());
        }
        let cross_off = (129 * block_len - 32) as u64;
        let cross = node
            .read_blob_range(&b_tree, cross_off, 64)
            .await
            .expect("read cross-block");
        assert_eq!(&cross[32..40], &block_tags[129]);
        assert_eq!(&cross[40..44], &129u32.to_le_bytes());

        // Out-of-bounds & overflow ranges must fail closed.
        assert!(
            node.read_blob_range(&b_tree, expected_total, 1)
                .await
                .is_err()
        );
        assert!(
            node.read_blob_range(&b_tree, u64::MAX - 4, 10)
                .await
                .is_err()
        );
        let _ = node.release_object_lease(l_tree);
    });
}

#[test]
fn manifest_branch_tamper_kind_confusion_no_compression_and_fail_closed_gc() {
    block_on(async {
        let (node, store, _counted, dev, dom, phase_id, phase_secret) =
            boot_node_with_domain(33).await;
        let index = DomainIndexKey::derive_from_phase_secret(dom, &phase_secret);

        let mut data_descs: Vec<ChunkDescriptor> = Vec::new();
        let mut data_plaintexts: Vec<Vec<u8>> = Vec::new();
        for i in 0u8..6 {
            let mut pt = vec![b'A' + i; 4096];
            pt[..2].copy_from_slice(&u16::from(i).to_le_bytes());
            let policy = if i == 3 {
                BlobCompressionPolicy::Auto(BlobCompressionPreset::Fast)
            } else {
                BlobCompressionPolicy::Off
            };
            let sealed = seal_chunk(
                &index,
                &pt,
                policy,
                |_| None,
                node_substrate::ChunkKey::from_bytes([i + 1; 32]),
                ObjectNonce::from_bytes([i + 10; 24]),
            )
            .expect("seal data chunk");
            let (Some(obj), desc) = sealed.into_parts() else {
                panic!("expected fresh chunk");
            };
            store
                .put_blob_chunk(desc.chunk_id(), Bytes::from(obj.to_canonical_bytes()))
                .await
                .expect("put data chunk");
            data_descs.push(desc);
            data_plaintexts.push(pt);
        }

        let (leaf0_obj, leaf0_ref) = seal_manifest_branch(
            dom,
            &ManifestBranchNodeV1::Leaf(data_descs[0..3].to_vec()),
            node_substrate::ChunkKey::from_bytes([0xA1; 32]),
            ObjectNonce::from_bytes([0xB1; 24]),
        )
        .expect("seal leaf0");
        let (leaf1_obj, leaf1_ref) = seal_manifest_branch(
            dom,
            &ManifestBranchNodeV1::Leaf(data_descs[3..6].to_vec()),
            node_substrate::ChunkKey::from_bytes([0xA2; 32]),
            ObjectNonce::from_bytes([0xB2; 24]),
        )
        .expect("seal leaf1");
        assert!(leaf0_ref.all_uncompressed());
        assert!(!leaf1_ref.all_uncompressed());

        let (mid_obj, mid_ref) = seal_manifest_branch(
            dom,
            &ManifestBranchNodeV1::Internal(vec![leaf0_ref.clone(), leaf1_ref.clone()]),
            node_substrate::ChunkKey::from_bytes([0xA3; 32]),
            ObjectNonce::from_bytes([0xB3; 24]),
        )
        .expect("seal mid");
        let (root_obj, root_ref) = seal_manifest_branch(
            dom,
            &ManifestBranchNodeV1::Internal(vec![mid_ref.clone()]),
            node_substrate::ChunkKey::from_bytes([0xA4; 32]),
            ObjectNonce::from_bytes([0xB4; 24]),
        )
        .expect("seal root");
        assert_eq!(root_ref.height(), 3);
        assert!(!root_ref.all_uncompressed());

        for (obj, bref) in [
            (&leaf0_obj, &leaf0_ref),
            (&leaf1_obj, &leaf1_ref),
            (&mid_obj, &mid_ref),
            (&root_obj, &root_ref),
        ] {
            store
                .put_blob_chunk(bref.chunk_id(), Bytes::from(obj.to_canonical_bytes()))
                .await
                .expect("put branch");
        }

        // Attack 1: Kind confusion (DataChunk substituted for ManifestBranch).
        let leaf0_bytes =
            ManifestBranchNodeV1::Leaf(data_descs[0..3].to_vec()).to_canonical_bytes();
        let bogus_hdr = CipherHeaderV1::new(
            CipherKind::DataChunk,
            dom,
            leaf0_bytes.len() as u64,
            ObjectNonce::from_bytes([0xC1; 24]),
        )
        .expect("bogus hdr");
        let bogus_aad = bogus_hdr.to_canonical_bytes();
        let bogus_key = SymmetricKey::from_bytes([0xD1; 32]);
        let (_, bogus_ct) = aead_encrypt(&bogus_key, bogus_hdr.nonce(), &bogus_aad, &leaf0_bytes)
            .expect("enc")
            .into_parts();
        let bogus_obj = CipherObjectV1::new(bogus_hdr, bogus_ct).expect("bogus obj");
        let bogus_ref = ManifestBranchRef::new(
            bogus_obj.id(),
            dom,
            1,
            leaf0_bytes.len() as u64,
            leaf0_ref.subtree_logical_length(),
            leaf0_ref.subtree_physical_length(),
            true,
            ChunkKey::from_bytes([0xD1; 32]),
        )
        .expect("bogus ref");
        assert!(
            open_manifest_branch(dom, &bogus_ref, &bogus_obj).is_err(),
            "DataChunk MUST NEVER open as ManifestBranch"
        );

        // Attack 2: Tampered ciphertext fails AEAD strictly before CBOR decode.
        let mut tampered_ct = leaf0_obj.ciphertext().to_vec();
        tampered_ct[0] ^= 0xFF;
        let tampered_obj =
            CipherObjectV1::new(leaf0_obj.header().clone(), tampered_ct).expect("obj");
        assert!(open_manifest_branch(dom, &leaf0_ref, &tampered_obj).is_err());

        // Attack 3: Forged `all_uncompressed = true` on a branch containing a Zstd chunk.
        let forged_leaf1_ref = ManifestBranchRef::new(
            leaf1_ref.chunk_id(),
            dom,
            1,
            leaf1_ref.encoded_length(),
            leaf1_ref.subtree_logical_length(),
            leaf1_ref.subtree_physical_length(),
            true,
            leaf1_ref.key().clone(),
        )
        .expect("forged ref");
        assert_eq!(
            open_manifest_branch(dom, &forged_leaf1_ref, &leaf1_obj),
            Err(KernelError::CompressionForbiddenForObject),
            "forged all_uncompressed=true MUST fail closed"
        );

        // Attack 4: NO_COMPRESSION object rejects compressed Tree BlobRef structurally at construction.
        let tree_blob = BlobRef::from_tree(dom, root_ref.clone()).expect("tree blob");
        let no_comp_payload = RecordPayloadV1::External(tree_blob.clone());
        let no_comp_genesis = ObjectGenesisV1 {
            type_id: TypeId::new("sys.blobtest").expect("type id"),
            creator_user: dev.user_id(),
            dag_policy: DagPolicy::mergeable(MAX_MERGEABLE_PARENTS).expect("dag"),
            write_policy: WritePolicy::Direct(BaseWritePolicy::DomainEditors),
            flags: ObjectFlags::NO_COMPRESSION,
            initial_content_root: Some(no_comp_payload.content_root()),
            creation_nonce: [0x51; 32],
        };
        let no_comp_refs = BoundedCanonicalSet::<_, MAX_RETAINED_REFS_PER_RECORD>::try_new(vec![
            RetentionRef::Blob(tree_blob.clone()),
        ])
        .expect("refs");
        assert_eq!(
            RecordPlaintextV1::genesis(no_comp_genesis, Some(no_comp_payload), no_comp_refs,),
            Err(KernelError::CompressionForbiddenForObject)
        );

        // Normal admission + full height-3 read verification.
        let normal_rec = make_object_with_blob(
            &dev,
            dom,
            phase_id,
            &phase_secret,
            ObjectFlags::default(),
            tree_blob.clone(),
            0x52,
        );
        assert!(matches!(
            node.admit_record_with_fabric_ops(normal_rec, AdmissionOrigin::Local, Vec::new())
                .await
                .expect("admit"),
            AcceptOutcome::Admitted { .. }
        ));
        let full_expected: Vec<u8> = data_plaintexts.concat();
        assert_eq!(
            node.read_blob_range(&tree_blob, 0, full_expected.len() as u64)
                .await
                .expect("read full height-3 tree"),
            full_expected
        );
        assert_eq!(
            node.read_blob_range(&tree_blob, 3 * 4096 + 10, 500)
                .await
                .expect("read Zstd leaf slice"),
            full_expected[(3 * 4096 + 10)..(3 * 4096 + 510)]
        );

        // Domain ownership check covers root, internal, leaf branches, AND leaf data chunks.
        for cid in [
            root_ref.chunk_id(),
            mid_ref.chunk_id(),
            leaf0_ref.chunk_id(),
            leaf1_ref.chunk_id(),
            data_descs[0].chunk_id(),
            data_descs[5].chunk_id(),
        ] {
            assert!(
                node.domain_owns_blob_chunk_async(dom, cid)
                    .await
                    .expect("owns"),
                "domain must own every branch & leaf chunk in live tree"
            );
        }

        // Conservative GC preserves ALL branches + leaves while reclaiming ONLY orphan chunks.
        let orphan_id = BlobChunkId::from_bytes([0xEE; 32]);
        store
            .put_blob_chunk(orphan_id, Bytes::from_static(b"orphan-garbage"))
            .await
            .expect("put orphan");
        let gc_out = node.step_conservative_gc(64).await.expect("gc");
        match gc_out {
            GcStepOutcome::Complete { reclaimable, .. } => {
                assert_eq!(reclaimable, vec![orphan_id]);
            }
            other => panic!("expected Complete reclaiming only orphan, got {other:?}"),
        }
        assert!(
            store
                .get_blob_chunk(orphan_id)
                .await
                .expect("get")
                .is_none()
        );
        assert_eq!(
            node.read_blob_range(&tree_blob, 0, full_expected.len() as u64)
                .await
                .expect("tree intact after gc"),
            full_expected
        );

        // Fail-Closed GC: deleting 1 ManifestBranch chunk MUST abort GC & keep ALL data chunks!
        let orphan2_id = BlobChunkId::from_bytes([0xEF; 32]);
        store
            .put_blob_chunk(orphan2_id, Bytes::from_static(b"orphan-2"))
            .await
            .expect("put orphan2");
        store
            .delete_blob_chunks(&[leaf1_ref.chunk_id()])
            .await
            .expect("delete leaf1 branch");
        let gc_fail_closed = node.step_conservative_gc(64).await.expect("gc fail-closed");
        assert_eq!(
            gc_fail_closed,
            GcStepOutcome::ConservativeAbortPendingDeps,
            "missing ManifestBranch MUST fail closed and abort GC"
        );
        for desc in &data_descs {
            assert!(
                store
                    .get_blob_chunk(desc.chunk_id())
                    .await
                    .expect("get data")
                    .is_some(),
                "fail-closed GC MUST NOT reclaim any data chunk when a branch is missing"
            );
        }
        assert_eq!(MANIFEST_BRANCH_FANOUT, 128);

        // Tamper vectors on `open_manifest_branch`:
        // 1. Mismatched chunk_id MUST fail closed!
        let bad_cid_ref = ManifestBranchRef::new(
            BlobChunkId::from_bytes([0xDD; 32]),
            dom,
            leaf1_ref.height(),
            leaf1_ref.encoded_length(),
            leaf1_ref.subtree_logical_length(),
            leaf1_ref.subtree_physical_length(),
            leaf1_ref.all_uncompressed(),
            leaf1_ref.key().clone(),
        )
        .expect("bad cid ref");
        assert!(
            open_manifest_branch(dom, &bad_cid_ref, &leaf1_obj).is_err(),
            "mismatched chunk_id MUST be rejected by open_manifest_branch"
        );

        // 2. Forged subtree_logical_length / subtree_physical_length / height MUST fail closed!
        let bad_log_ref = ManifestBranchRef::new(
            leaf1_ref.chunk_id(),
            dom,
            leaf1_ref.height(),
            leaf1_ref.encoded_length(),
            leaf1_ref.subtree_logical_length() + 1,
            leaf1_ref.subtree_physical_length(),
            leaf1_ref.all_uncompressed(),
            leaf1_ref.key().clone(),
        )
        .expect("bad log ref");
        assert_eq!(
            open_manifest_branch(dom, &bad_log_ref, &leaf1_obj),
            Err(KernelError::InvalidBlobRange),
            "forged subtree_logical_length MUST fail closed"
        );
        let bad_height_ref = ManifestBranchRef::new(
            leaf1_ref.chunk_id(),
            dom,
            2, // actual is 1
            leaf1_ref.encoded_length(),
            leaf1_ref.subtree_logical_length(),
            leaf1_ref.subtree_physical_length(),
            leaf1_ref.all_uncompressed(),
            leaf1_ref.key().clone(),
        )
        .expect("bad height ref");
        assert_eq!(
            open_manifest_branch(dom, &bad_height_ref, &leaf1_obj),
            Err(KernelError::InvalidBlobRange),
            "forged branch height MUST fail closed"
        );

        // 3. Corrupt ManifestBranch ciphertext in store MUST also fail-closed in GC!
        store
            .put_blob_chunk(leaf1_ref.chunk_id(), Bytes::from_static(b"corrupt-branch"))
            .await
            .expect("put corrupt branch");
        assert_eq!(
            node.step_conservative_gc(64).await.expect("gc corrupt"),
            GcStepOutcome::ConservativeAbortPendingDeps,
            "corrupt ManifestBranch ciphertext MUST fail closed and abort GC"
        );

        // 4. Merkle DAG exponential amplification DoS protection (4-chunk >64 MiB logical file):
        //    Repeating `leaf1_ref` 128x in Internal(h=2) and repeating that 128x in Internal(h=3)
        //    yields ~128^2 * 48 KiB (~768 MiB) logical size from 4 chunks; LocalNode::read_blob_range
        //    MUST reject `len > 64 MiB` fail-closed WITHOUT OOM!
        store
            .put_blob_chunk(
                leaf1_ref.chunk_id(),
                Bytes::from(leaf1_obj.to_canonical_bytes()),
            )
            .await
            .expect("restore leaf1");
        let amp_h2_node = ManifestBranchNodeV1::Internal(vec![leaf1_ref.clone(); 128]);
        let (amp_h2_obj, amp_h2_ref) = seal_manifest_branch(
            dom,
            &amp_h2_node,
            node_substrate::ChunkKey::from_bytes([0xA1; 32]),
            ObjectNonce::from_bytes([0xA1; 24]),
        )
        .expect("seal amp h2");
        store
            .put_blob_chunk(
                amp_h2_ref.chunk_id(),
                Bytes::from(amp_h2_obj.to_canonical_bytes()),
            )
            .await
            .expect("put amp h2");
        let amp_h3_node = ManifestBranchNodeV1::Internal(vec![amp_h2_ref; 128]);
        let (amp_h3_obj, amp_h3_ref) = seal_manifest_branch(
            dom,
            &amp_h3_node,
            node_substrate::ChunkKey::from_bytes([0xA2; 32]),
            ObjectNonce::from_bytes([0xA2; 24]),
        )
        .expect("seal amp h3");
        store
            .put_blob_chunk(
                amp_h3_ref.chunk_id(),
                Bytes::from(amp_h3_obj.to_canonical_bytes()),
            )
            .await
            .expect("put amp h3");
        let amp_blob = BlobRef::from_tree(dom, amp_h3_ref).expect("amp blob");
        assert!(amp_blob.total_logical_length() > 64 * 1024 * 1024);
        let oom_res = node
            .read_blob_range(&amp_blob, 0, amp_blob.total_logical_length())
            .await;
        assert!(
            oom_res.is_err(),
            "DAG-amplified >64 MiB read_blob_range MUST fail closed without OOM"
        );

        // 5. Sub-64 MiB Merkle DAG amplification DoS protection:
        //    5a. Exceed `MAX_READ_BLOB_PLAN_CHUNKS` (16,384) while `total_logical_length < 64 MiB`!
        //        160-byte data chunk x 128 (Leaf) x 128 (h=2) x 2 (h=3) = 32,768 chunks (~5 MiB < 64 MiB).
        let tiny_pt = vec![0x42u8; 160];
        let tiny_sealed = seal_chunk(
            &index,
            &tiny_pt,
            BlobCompressionPolicy::Off,
            |_| None,
            node_substrate::ChunkKey::from_bytes([0xE1; 32]),
            ObjectNonce::from_bytes([0xE1; 24]),
        )
        .expect("seal tiny");
        let (Some(tiny_obj), tiny_desc) = tiny_sealed.into_parts() else {
            panic!("fresh tiny");
        };
        store
            .put_blob_chunk(
                tiny_desc.chunk_id(),
                Bytes::from(tiny_obj.to_canonical_bytes()),
            )
            .await
            .expect("put tiny");
        let (tiny_l1_obj, tiny_l1_ref) = seal_manifest_branch(
            dom,
            &ManifestBranchNodeV1::Leaf(vec![tiny_desc.clone(); 128]),
            node_substrate::ChunkKey::from_bytes([0xE2; 32]),
            ObjectNonce::from_bytes([0xE2; 24]),
        )
        .expect("tiny l1");
        let (tiny_h2_obj, tiny_h2_ref) = seal_manifest_branch(
            dom,
            &ManifestBranchNodeV1::Internal(vec![tiny_l1_ref.clone(); 128]),
            node_substrate::ChunkKey::from_bytes([0xE3; 32]),
            ObjectNonce::from_bytes([0xE3; 24]),
        )
        .expect("tiny h2");
        let (tiny_h3_obj, tiny_h3_ref) = seal_manifest_branch(
            dom,
            &ManifestBranchNodeV1::Internal(vec![tiny_h2_ref.clone(); 2]),
            node_substrate::ChunkKey::from_bytes([0xE4; 32]),
            ObjectNonce::from_bytes([0xE4; 24]),
        )
        .expect("tiny h3");
        for (o, r) in [
            (&tiny_l1_obj, &tiny_l1_ref),
            (&tiny_h2_obj, &tiny_h2_ref),
            (&tiny_h3_obj, &tiny_h3_ref),
        ] {
            store
                .put_blob_chunk(r.chunk_id(), Bytes::from(o.to_canonical_bytes()))
                .await
                .expect("put tiny branch");
        }
        let plan_cap_blob = BlobRef::from_tree(dom, tiny_h3_ref.clone()).expect("plan cap blob");
        assert!(plan_cap_blob.total_logical_length() < 64 * 1024 * 1024);
        let plan_cap_node_err = node
            .read_blob_range(&plan_cap_blob, 0, plan_cap_blob.total_logical_length())
            .await
            .map(|b| b.len())
            .expect_err("sub-64 MiB >16384-chunk DAG MUST fail QuotaExceeded in LocalNode");
        assert!(
            matches!(
                plan_cap_node_err,
                node_substrate::NodeError::Kernel(KernelError::QuotaExceeded)
            ),
            "expected QuotaExceeded on plan chunks cap, got {plan_cap_node_err:?}"
        );
        // Verify pure replica_kernel::read_blob_range ALSO enforces the exact same cap!
        let mut branch_map = BTreeMap::new();
        branch_map.insert(tiny_desc.chunk_id(), tiny_obj.clone());
        branch_map.insert(tiny_l1_ref.chunk_id(), tiny_l1_obj);
        branch_map.insert(tiny_h2_ref.chunk_id(), tiny_h2_obj);
        branch_map.insert(tiny_h3_ref.chunk_id(), tiny_h3_obj);
        let plan_cap_kernel_err = replica_kernel::read_blob_range(
            dom,
            &plan_cap_blob,
            0,
            plan_cap_blob.total_logical_length(),
            |cid| branch_map.get(&cid).cloned(),
        )
        .map(|b| b.len())
        .expect_err("sub-64 MiB >16384-chunk DAG MUST fail QuotaExceeded in replica_kernel");
        assert_eq!(plan_cap_kernel_err, KernelError::QuotaExceeded);

        //    5b. Exceed `MAX_READ_BLOB_BRANCH_VISITS` (4,096) while chunk count (5,120) < 16,384
        //        and total_logical_length (~819 KiB) << 64 MiB!
        //        1-chunk Leaf x 128 (h=2) x 40 (h=3) = 5,120 leaf branch visits > 4,096.
        let (single_l1_obj, single_l1_ref) = seal_manifest_branch(
            dom,
            &ManifestBranchNodeV1::Leaf(vec![tiny_desc.clone()]),
            node_substrate::ChunkKey::from_bytes([0xE5; 32]),
            ObjectNonce::from_bytes([0xE5; 24]),
        )
        .expect("single l1");
        let (visit_h2_obj, visit_h2_ref) = seal_manifest_branch(
            dom,
            &ManifestBranchNodeV1::Internal(vec![single_l1_ref.clone(); 128]),
            node_substrate::ChunkKey::from_bytes([0xE6; 32]),
            ObjectNonce::from_bytes([0xE6; 24]),
        )
        .expect("visit h2");
        let (visit_h3_obj, visit_h3_ref) = seal_manifest_branch(
            dom,
            &ManifestBranchNodeV1::Internal(vec![visit_h2_ref.clone(); 40]),
            node_substrate::ChunkKey::from_bytes([0xE7; 32]),
            ObjectNonce::from_bytes([0xE7; 24]),
        )
        .expect("visit h3");
        for (o, r) in [
            (&single_l1_obj, &single_l1_ref),
            (&visit_h2_obj, &visit_h2_ref),
            (&visit_h3_obj, &visit_h3_ref),
        ] {
            store
                .put_blob_chunk(r.chunk_id(), Bytes::from(o.to_canonical_bytes()))
                .await
                .expect("put visit branch");
        }
        let visit_cap_blob = BlobRef::from_tree(dom, visit_h3_ref.clone()).expect("visit cap blob");
        assert!(visit_cap_blob.total_logical_length() < 1024 * 1024);
        let visit_cap_node_err = node
            .read_blob_range(&visit_cap_blob, 0, visit_cap_blob.total_logical_length())
            .await
            .map(|b| b.len())
            .expect_err("sub-64 MiB >4096 branch visits MUST fail QuotaExceeded in LocalNode");
        assert!(
            matches!(
                visit_cap_node_err,
                node_substrate::NodeError::Kernel(KernelError::QuotaExceeded)
            ),
            "expected QuotaExceeded on branch visits cap, got {visit_cap_node_err:?}"
        );
        branch_map.insert(single_l1_ref.chunk_id(), single_l1_obj);
        branch_map.insert(visit_h2_ref.chunk_id(), visit_h2_obj);
        branch_map.insert(visit_h3_ref.chunk_id(), visit_h3_obj);
        let visit_cap_kernel_err = replica_kernel::read_blob_range(
            dom,
            &visit_cap_blob,
            0,
            visit_cap_blob.total_logical_length(),
            |cid| branch_map.get(&cid).cloned(),
        )
        .map(|b| b.len())
        .expect_err("sub-64 MiB >4096 branch visits MUST fail QuotaExceeded in replica_kernel");
        assert_eq!(visit_cap_kernel_err, KernelError::QuotaExceeded);

        // 6. Real `finish_gc_sweep` Mark->Sweep TOCTOU protection:
        //    Run `step_gc_mark_only` cleanly while `tree_blob` is intact, THEN delete live
        //    `leaf1_ref` before calling `finish_gc_sweep` -> MUST abort fail-closed and keep ALL chunks!
        let toctou_orphan = BlobChunkId::from_bytes([0xFA; 32]);
        store
            .put_blob_chunk(toctou_orphan, Bytes::from_static(b"toctou-orphan"))
            .await
            .expect("put toctou orphan");
        let mark_out = node.step_gc_mark_only(64).await.expect("mark only");
        let reclaimable = match mark_out {
            GcStepOutcome::Complete { reclaimable, .. } => {
                assert!(reclaimable.contains(&toctou_orphan));
                reclaimable
            }
            other => panic!("expected Complete from step_gc_mark_only, got {other:?}"),
        };
        // Delete live ManifestBranch between Mark and Sweep!
        store
            .delete_blob_chunks(&[leaf1_ref.chunk_id()])
            .await
            .expect("delete leaf1 between mark and sweep");
        let sweep_out = node
            .finish_gc_sweep(&reclaimable)
            .await
            .expect("finish_gc_sweep");
        assert_eq!(
            sweep_out,
            GcStepOutcome::ConservativeAbortPendingDeps,
            "finish_gc_sweep MUST re-expand tree manifests and abort fail-closed when a live branch vanishes!"
        );
        assert!(
            store
                .get_blob_chunk(toctou_orphan)
                .await
                .expect("get orphan")
                .is_some(),
            "aborted finish_gc_sweep MUST NOT delete any chunk"
        );
        for desc in &data_descs {
            assert!(
                store
                    .get_blob_chunk(desc.chunk_id())
                    .await
                    .expect("get data")
                    .is_some(),
                "aborted finish_gc_sweep MUST preserve all live data chunks"
            );
        }
    });
}
