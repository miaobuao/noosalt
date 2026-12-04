//! Streaming & Range-Selective Blob I/O Regression Tests.
//!
//! Proves:
//! 1. `LocalNode::read_blob_range` fetches and decrypts ONLY the FastCDC chunks intersecting
//!    `[offset, offset + len)` (never scanning or fetching unrelated chunks of a multi-GB blob).
//! 2. `LocalNode::write_blob_chunk` incrementally cuts, seals, and persists finalized FastCDC
//!    chunks as soon as the rolling tail reaches `MAX_CHUNK_BYTES` (4 MiB), keeping peak RAM
//!    bounded while producing bit-for-bit identical chunk boundaries to whole-buffer `split_fastcdc`,
//!    protecting in-flight chunks from concurrent GC via `ObjectLease`, and reclaiming staged
//!    chunks cleanly after `abort_blob_write`.
//! 3. `physical_quota_bytes` is enforced early during streaming writes and across concurrent
//!    active sessions.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use node_substrate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore};
use node_substrate::{
    AccessDomainId, BlobChunkId, BlobCompressionPolicy, ChunkKey, DeviceIdentity, DomainIndexKey,
    EndpointId, GcStepOutcome, HalError, HalFuture, KeyRange, KvNamespace, KvPage, KvWriteOp,
    LocalNode, NodeError, ObjectNonce, PageCursor, PhaseSecret, RawStorePort, SealedChunk,
    UserControlOp, UserControlRecordV1, UserIdentity, WireValue, seal_chunk, split_fastcdc,
};
use peer_fabric::{DomainGenesisSpec, FabricDataPlane, FabricNode, PeerCaps};

#[derive(Clone)]
struct CountingRawStore {
    inner: InMemoryRawStore,
    puts: Arc<Mutex<Vec<BlobChunkId>>>,
    gets: Arc<Mutex<Vec<BlobChunkId>>>,
}

impl CountingRawStore {
    fn new() -> Self {
        Self {
            inner: InMemoryRawStore::new(),
            puts: Arc::new(Mutex::new(Vec::new())),
            gets: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn take_puts(&self) -> Vec<BlobChunkId> {
        let mut g = self.puts.lock().expect("puts lock");
        std::mem::take(&mut *g)
    }

    fn take_gets(&self) -> Vec<BlobChunkId> {
        let mut g = self.gets.lock().expect("gets lock");
        std::mem::take(&mut *g)
    }

    fn put_count(&self) -> usize {
        self.puts.lock().expect("puts lock").len()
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
        self.puts.lock().expect("puts lock").push(id);
        self.inner.put_blob_chunk(id, bytes)
    }

    fn get_blob_chunk(&self, id: BlobChunkId) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        self.gets.lock().expect("gets lock").push(id);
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

/// Deterministic high-entropy byte generator (xorshift64*) so FastCDC cuts realistic ~1 MiB chunks
/// and Zstd does not collapse the entire buffer into trivial repetitions.
fn pseudorandom_bytes(seed: u64, len: usize) -> Vec<u8> {
    let mut state = seed | 1;
    let mut out = Vec::with_capacity(len);
    while out.len() < len {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        let word = state.wrapping_mul(0x2545_F491_4F6C_DD1D).to_le_bytes();
        let take = (len - out.len()).min(word.len());
        out.extend_from_slice(&word[..take]);
    }
    out
}

async fn boot_local_with_domain(seed: u8) -> (Arc<LocalNode>, CountingRawStore, AccessDomainId) {
    let hub = InMemoryNetHub::new();
    let env = Arc::new(DeterministicEnv::new(u64::from(seed), 1_760_000_000_000));
    let user = UserIdentity::from_seed([seed; 32]);
    let device = DeviceIdentity::from_seed(user.user_id(), [seed.wrapping_add(10); 32]);
    let endpoint = EndpointId::from_bytes([seed; 32]);
    let store = CountingRawStore::new();
    let local = LocalNode::boot_from_store(
        device.clone(),
        hub.register_endpoint(endpoint),
        Arc::new(store.clone()),
        Arc::new(InMemoryKey::from_seed([seed.wrapping_add(100); 32])),
        env,
    )
    .await
    .expect("boot local");
    local
        .apply_user_control(UserControlRecordV1::sign_genesis(
            &user,
            UserControlOp::AuthorizeDevice {
                device: device.device_id(),
                hpke_pubkey: device.hpke_public_key(),
            },
        ))
        .await
        .expect("auth own device");

    let domain = AccessDomainId::from_bytes([seed.wrapping_add(0x40); 32]);
    let fabric = FabricNode::boot(Arc::clone(&local), PeerCaps::default())
        .await
        .expect("boot fabric");
    fabric
        .create_domain(DomainGenesisSpec {
            domain,
            parent_domain: None,
            initial_members: BTreeMap::new(),
        })
        .await
        .expect("create domain");
    (local, store, domain)
}

#[tokio::test]
async fn read_blob_range_fetches_and_decrypts_only_intersecting_chunks() {
    let (local, store, domain) = boot_local_with_domain(1).await;
    let payload = pseudorandom_bytes(0xDEAD_BEEF_1234_5678, 5 * 1024 * 1024 + 512 * 1024);

    let sid = local
        .begin_blob_write(domain, BlobCompressionPolicy::Off)
        .expect("begin");
    local.write_blob_chunk(sid, &payload).await.expect("write");
    let (blob, _lease) = local.commit_blob_write(sid).await.expect("commit");
    assert!(
        blob.chunks().len() >= 3,
        "expected >= 3 FastCDC chunks for 5.5 MiB payload, got {}",
        blob.chunks().len()
    );

    // 1. Zero-length range MUST fetch ZERO chunks from RawStorePort!
    let _ = store.take_gets();
    let empty = local
        .read_blob_range(&blob, 123, 0)
        .await
        .expect("zero read");
    assert!(empty.is_empty());
    assert!(
        store.take_gets().is_empty(),
        "zero-length read must perform zero RawStorePort chunk fetches"
    );

    // 2. Single-chunk slice strictly inside chunk #1 MUST fetch ONLY chunk #1!
    let chunk0_len = blob.chunks()[0].logical_length();
    let chunk1_len = blob.chunks()[1].logical_length();
    let off = chunk0_len + 1024;
    let len = 4096u64.min(chunk1_len.saturating_sub(1024));
    let got = local
        .read_blob_range(&blob, off, len)
        .await
        .expect("single chunk read");
    let off_usize = usize::try_from(off).expect("usize");
    let len_usize = usize::try_from(len).expect("usize");
    assert_eq!(got, payload[off_usize..off_usize + len_usize]);
    let fetched = store.take_gets();
    assert_eq!(
        fetched,
        vec![blob.chunks()[1].chunk_id()],
        "range inside chunk #1 must fetch ONLY chunk #1"
    );

    // 3. Cross-boundary range spanning chunk #1 and chunk #2 MUST fetch ONLY chunks #1 and #2!
    let boundary = chunk0_len + chunk1_len;
    let cross_off = boundary - 512;
    let cross_len = 1024u64;
    let cross = local
        .read_blob_range(&blob, cross_off, cross_len)
        .await
        .expect("cross boundary read");
    let cross_off_usize = usize::try_from(cross_off).expect("usize");
    assert_eq!(cross, payload[cross_off_usize..cross_off_usize + 1024]);
    let cross_fetched = store.take_gets();
    assert_eq!(
        cross_fetched,
        vec![blob.chunks()[1].chunk_id(), blob.chunks()[2].chunk_id()],
        "cross-boundary read must fetch ONLY the two intersecting chunks"
    );

    // 4. Delete chunk #0 and last chunk from RawStorePort directly; reading chunk #1 STILL succeeds!
    let last_idx = blob.chunks().len() - 1;
    assert_ne!(last_idx, 1);
    store
        .delete_blob_chunks(&[
            blob.chunks()[0].chunk_id(),
            blob.chunks()[last_idx].chunk_id(),
        ])
        .await
        .expect("delete unrelated chunks");
    let _ = store.take_gets();
    let got_after_delete = local
        .read_blob_range(&blob, off, len)
        .await
        .expect("read of chunk #1 must succeed even when unrelated chunks are absent");
    assert_eq!(got_after_delete, payload[off_usize..off_usize + len_usize]);
    assert_eq!(store.take_gets(), vec![blob.chunks()[1].chunk_id()]);
}

#[tokio::test]
async fn streaming_blob_write_flushes_incrementally_matches_fastcdc_and_survives_gc_or_reclaims_on_abort()
 {
    let (local, store, domain) = boot_local_with_domain(2).await;
    let payload = pseudorandom_bytes(0xCAFE_BABE_9999_0001, 9 * 1024 * 1024 + 123_456);
    let expected_splits = split_fastcdc(&payload);
    assert!(
        expected_splits.len() >= 5,
        "expected >= 5 FastCDC chunks for 9.1 MiB payload, got {}",
        expected_splits.len()
    );

    let _ = store.take_puts();
    let sid = local
        .begin_blob_write(domain, BlobCompressionPolicy::default())
        .expect("begin stream");

    // Feed 9.1 MiB in small 64 KiB increments.
    let mut mid_stream_gc_checked = false;
    for chunk in payload.chunks(64 * 1024) {
        local
            .write_blob_chunk(sid, chunk)
            .await
            .expect("write stream slice");
        // Once streaming has flushed at least 2 chunks BEFORE commit, run a conservative GC step
        // to prove in-flight staged chunks are protected by the session's active ObjectLease!
        if !mid_stream_gc_checked && store.put_count() >= 2 {
            mid_stream_gc_checked = true;
            let gc = local
                .step_conservative_gc(10_000)
                .await
                .expect("mid-stream gc");
            match gc {
                GcStepOutcome::Complete { reclaimable, .. } => {
                    assert!(
                        reclaimable.is_empty(),
                        "in-flight streaming chunks must NEVER be reclaimed by GC: {reclaimable:?}"
                    );
                }
                other => panic!("unexpected mid-stream GC outcome: {other:?}"),
            }
        }
    }

    let puts_before_commit = store.put_count();
    assert!(
        puts_before_commit >= 3,
        "streaming write must flush finalized chunks BEFORE commit_blob_write (got {puts_before_commit})"
    );
    assert!(
        mid_stream_gc_checked,
        "mid-stream GC invariant must have run"
    );

    let (blob, lease_id) = local.commit_blob_write(sid).await.expect("commit stream");
    let total_puts = store.take_puts().len();
    assert_eq!(
        total_puts,
        blob.chunks().len(),
        "every unique chunk should be persisted exactly once across stream + commit"
    );

    // Chunk boundaries MUST match whole-buffer `split_fastcdc` bit-for-bit!
    let streamed_lens: Vec<usize> = blob
        .chunks()
        .iter()
        .map(|c| usize::try_from(c.logical_length()).expect("usize"))
        .collect();
    let oneshot_lens: Vec<usize> = expected_splits
        .iter()
        .map(node_substrate::FastCdcSplit::length)
        .collect();
    assert_eq!(
        streamed_lens, oneshot_lens,
        "incremental streaming FastCDC chunk boundaries must match one-shot split_fastcdc exactly"
    );

    // Full read-back matches byte-for-byte.
    let read_back = local
        .read_blob_range(&blob, 0, blob.total_logical_length())
        .await
        .expect("read full streamed blob");
    assert_eq!(read_back, payload);

    // Now start a second 6 MiB upload, flush chunks mid-stream, and ABORT!
    let abort_payload = pseudorandom_bytes(0x1111_2222_3333_4444, 6 * 1024 * 1024);
    let _ = store.take_puts();
    let abort_sid = local
        .begin_blob_write(domain, BlobCompressionPolicy::Off)
        .expect("begin abort stream");
    for chunk in abort_payload.chunks(256 * 1024) {
        local
            .write_blob_chunk(abort_sid, chunk)
            .await
            .expect("write abort slice");
    }
    let staged_for_abort = store.take_puts();
    assert!(
        !staged_for_abort.is_empty(),
        "6 MiB stream should have staged chunks before abort"
    );
    local.abort_blob_write(abort_sid).expect("abort stream");

    // Releasing the aborted session's ObjectLease MUST allow GC to reclaim ALL staged aborted chunks
    // while keeping the first committed blob's chunks protected under `lease_id`!
    let gc_after_abort = local
        .step_conservative_gc(10_000)
        .await
        .expect("gc after abort");
    match gc_after_abort {
        GcStepOutcome::Complete { reclaimable, .. } => {
            for cid in &staged_for_abort {
                assert!(
                    reclaimable.contains(cid),
                    "aborted staged chunk {cid:?} must be reclaimed by GC"
                );
            }
            for c in blob.chunks() {
                assert!(
                    !reclaimable.contains(&c.chunk_id()),
                    "leased committed chunk {:?} must stay protected",
                    c.chunk_id()
                );
            }
        }
        other => panic!("unexpected GC outcome after abort: {other:?}"),
    }
    local.release_object_lease(lease_id).expect("release lease");
}

#[tokio::test]
async fn streaming_blob_write_enforces_physical_quota_early_across_concurrent_sessions() {
    let (local, _store, domain) = boot_local_with_domain(3).await;
    // Set physical quota to 5 MiB.
    local
        .set_physical_quota_bytes(Some(5 * 1024 * 1024))
        .expect("set quota");

    let s1 = local
        .begin_blob_write(domain, BlobCompressionPolicy::Off)
        .expect("begin s1");
    let s2 = local
        .begin_blob_write(domain, BlobCompressionPolicy::Off)
        .expect("begin s2");

    // Stream 4.5 MiB into s1 (some chunks flush, staying under 5 MiB quota).
    let data1 = pseudorandom_bytes(0xAAAA_0001, 4 * 1024 * 1024 + 512 * 1024);
    local
        .write_blob_chunk(s1, &data1)
        .await
        .expect("s1 within quota");

    // Now stream 4.5 MiB into s2 concurrently -> combined pending physical exceeds 5 MiB quota!
    let data2 = pseudorandom_bytes(0xBBBB_0002, 4 * 1024 * 1024 + 512 * 1024);
    let err = match local.write_blob_chunk(s2, &data2).await {
        Err(e) => e,
        Ok(()) => local
            .commit_blob_write(s2)
            .await
            .expect_err("combined concurrent sessions must not exceed physical quota"),
    };
    assert_eq!(err, NodeError::QuotaExceeded);

    // Abort s2 -> s1 can still commit cleanly under the 5 MiB quota!
    local.abort_blob_write(s2).expect("abort s2");
    let (blob1, lease1) = local
        .commit_blob_write(s1)
        .await
        .expect("s1 commits cleanly after s2 aborts");
    assert_eq!(blob1.total_logical_length(), data1.len() as u64);

    // Direct raw blob ingestion (single and batch) MUST also enforce the 5 MiB physical quota
    // fail-closed via `ChunkQuotaLedger::check_additional_bytes`!
    let extra_index =
        DomainIndexKey::derive_from_phase_secret(domain, &PhaseSecret::from_bytes([0x5C; 32]));
    let extra_plain = pseudorandom_bytes(0xCCCC_0003, 1024 * 1024);
    let SealedChunk::Fresh {
        object: extra_obj,
        descriptor: extra_desc,
        ..
    } = seal_chunk(
        &extra_index,
        &extra_plain,
        BlobCompressionPolicy::Off,
        |_| None,
        ChunkKey::from_bytes([0x6D; 32]),
        ObjectNonce::from_bytes([0x7E; 24]),
    )
    .expect("seal extra chunk")
    else {
        panic!("expected Fresh sealed chunk");
    };
    let extra_bytes = Bytes::from(extra_obj.to_canonical_bytes());
    let extra_cid = extra_desc.chunk_id();
    assert_eq!(
        local
            .put_raw_blob_chunk(extra_cid, extra_bytes.clone())
            .await,
        Err(NodeError::QuotaExceeded),
        "put_raw_blob_chunk must reject chunks exceeding physical quota"
    );
    assert_eq!(
        local
            .put_raw_blob_chunks_batch(vec![(extra_cid, extra_bytes)])
            .await,
        Err(NodeError::QuotaExceeded),
        "put_raw_blob_chunks_batch must reject batches exceeding physical quota"
    );

    local.release_object_lease(lease1).expect("release lease1");
}
