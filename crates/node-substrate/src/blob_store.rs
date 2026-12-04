//! Constant-memory streaming Blob writer (`O(MAX_CHUNK_BYTES)` RAM), Merkle B-tree manifest
//! builder, `O(log_128 N)` random range reader, and 64-bit physical quota accounting.

use std::collections::{BTreeMap, BTreeSet};

use bytes::Bytes;
use replica_kernel::blob::{
    MAX_READ_BLOB_BRANCH_VISITS, MAX_READ_BLOB_PLAN_CHUNKS, MAX_READ_BLOB_RANGE_BYTES,
};
use replica_kernel::{
    AccessDomainId, BlobChunkId, BlobCompressionPolicy, BlobManifestV1, BlobRef, ChunkDescriptor,
    ChunkFingerprint, ChunkKey, CipherObjectV1, CoreError, DomainControlId, DomainIndexKey,
    KernelError, MANIFEST_BRANCH_FANOUT, MAX_CHUNK_BYTES, MAX_MANIFEST_DEPTH, ManifestBranchNodeV1,
    ManifestBranchRef, ObjectNonce, SealedChunk, WireValue, open_chunk, open_manifest_branch,
    seal_chunk, seal_manifest_branch, split_fastcdc,
};

use crate::gc::{LeaseId, ObjectLease};
use crate::hal::{HalError, KvWriteOp};
use crate::lifecycle::{LocalNode, NodeError, NodeLifecycle};
use crate::store_schema::{
    META_KEY_PHYSICAL_BLOB_BYTES, META_KEY_PHYSICAL_QUOTA_BYTES, NS_META,
    NS_PENDING_MANIFEST_INDEX, encode_u64_meta, pending_manifest_key, unseal_pending_manifest_row,
};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct BlobWriteSessionId(pub u64);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct BlobStorageStats {
    pub logical_bytes: u64,
    pub physical_bytes: u64,
}

/// Constant-memory streaming Merkle B-tree manifest builder (`O(log_128 N)` RAM).
/// Keeps blobs with `<= MANIFEST_BRANCH_FANOUT` chunks inline (zero extra hops) and promotes
/// larger blobs into a balanced, uniform-height encrypted `CipherKind::ManifestBranch` tree.
pub(crate) struct StreamingManifestBuilder {
    domain: AccessDomainId,
    leaf_buf: Vec<ChunkDescriptor>,
    levels: [Vec<ManifestBranchRef>; (MAX_MANIFEST_DEPTH as usize) - 1],
}

impl StreamingManifestBuilder {
    fn new(domain: AccessDomainId) -> Self {
        Self {
            domain,
            leaf_buf: Vec::new(),
            levels: [Vec::new(), Vec::new(), Vec::new()],
        }
    }

    fn push_chunks<F>(
        &mut self,
        chunks: Vec<ChunkDescriptor>,
        out_branch_writes: &mut Vec<(BlobChunkId, Bytes)>,
        mut seal_node: F,
    ) -> Result<(), NodeError>
    where
        F: FnMut(
            AccessDomainId,
            &ManifestBranchNodeV1,
        ) -> Result<(BlobChunkId, Bytes, ManifestBranchRef), NodeError>,
    {
        for desc in chunks {
            self.leaf_buf.push(desc);
            if self.leaf_buf.len() > MANIFEST_BRANCH_FANOUT {
                let batch: Vec<ChunkDescriptor> =
                    self.leaf_buf.drain(..MANIFEST_BRANCH_FANOUT).collect();
                let (cid, raw, branch_ref) =
                    seal_node(self.domain, &ManifestBranchNodeV1::Leaf(batch))?;
                out_branch_writes.push((cid, raw));
                self.levels[0].push(branch_ref);

                for lvl in 0..self.levels.len() {
                    if self.levels[lvl].len() > MANIFEST_BRANCH_FANOUT {
                        let parent_batch: Vec<ManifestBranchRef> =
                            self.levels[lvl].drain(..MANIFEST_BRANCH_FANOUT).collect();
                        if lvl + 1 >= self.levels.len() {
                            return Err(KernelError::InvalidBlobRange.into());
                        }
                        let (pcid, praw, pref) =
                            seal_node(self.domain, &ManifestBranchNodeV1::Internal(parent_batch))?;
                        out_branch_writes.push((pcid, praw));
                        self.levels[lvl + 1].push(pref);
                    } else {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    fn finish<F>(
        mut self,
        out_branch_writes: &mut Vec<(BlobChunkId, Bytes)>,
        mut seal_node: F,
    ) -> Result<BlobRef, NodeError>
    where
        F: FnMut(
            AccessDomainId,
            &ManifestBranchNodeV1,
        ) -> Result<(BlobChunkId, Bytes, ManifestBranchRef), NodeError>,
    {
        let has_tree = self.levels.iter().any(|lvl| !lvl.is_empty());
        if !has_tree {
            return Ok(BlobRef::new(self.domain, self.leaf_buf)?);
        }
        if !self.leaf_buf.is_empty() {
            let batch = std::mem::take(&mut self.leaf_buf);
            let (cid, raw, branch_ref) =
                seal_node(self.domain, &ManifestBranchNodeV1::Leaf(batch))?;
            out_branch_writes.push((cid, raw));
            self.levels[0].push(branch_ref);
        }

        let mut root: Option<ManifestBranchRef> = None;
        for lvl in 0..self.levels.len() {
            if self.levels[lvl].is_empty() {
                continue;
            }
            let higher_non_empty = self.levels[(lvl + 1)..].iter().any(|h| !h.is_empty());
            if !higher_non_empty && self.levels[lvl].len() == 1 {
                root = self.levels[lvl].pop();
                break;
            }
            while !self.levels[lvl].is_empty() {
                let take = self.levels[lvl].len().min(MANIFEST_BRANCH_FANOUT);
                let batch: Vec<ManifestBranchRef> = self.levels[lvl].drain(..take).collect();
                let (pcid, praw, pref) =
                    seal_node(self.domain, &ManifestBranchNodeV1::Internal(batch))?;
                out_branch_writes.push((pcid, praw));
                if lvl + 1 < self.levels.len() {
                    self.levels[lvl + 1].push(pref);
                } else {
                    if !self.levels[lvl].is_empty() || root.is_some() {
                        return Err(KernelError::InvalidBlobRange.into());
                    }
                    root = Some(pref);
                }
            }
        }
        let root = root.ok_or(KernelError::InvalidBlobRange)?;
        Ok(BlobRef::from_tree(self.domain, root)?)
    }
}

pub(crate) struct ActiveBlobSession {
    pub(crate) domain: AccessDomainId,
    pub(crate) policy: BlobCompressionPolicy,
    pub(crate) tail: Vec<u8>,
    pub(crate) manifest: StreamingManifestBuilder,
    pub(crate) staged_new_chunks: Vec<(DomainControlId, ChunkFingerprint, ChunkDescriptor)>,
    pub(crate) staged_dedup: BTreeMap<(DomainControlId, ChunkFingerprint), ChunkDescriptor>,
    /// Newly written physical chunks staged by this session (excluding pre-existing deduplicated
    /// chunks), so `abort_blob_write` can immediately reconcile the quota ledger while GC reclaims
    /// them from disk without double-subtracting.
    pub(crate) staged_written_chunks: BTreeMap<BlobChunkId, u64>,
    pub(crate) pending_added_logical: u64,
    pub(crate) lease_id: LeaseId,
    pub(crate) write_in_progress: bool,
}

/// Pure 64-bit quota accounting update: maintains `physical_bytes == sum(chunk sizes)`
/// across insert (`prev == None`), overwrite (`prev == Some(old)`), and remove (`next == None`).
pub(crate) fn update_physical_bytes(
    current: u64,
    prev_len: Option<u64>,
    next_len: Option<u64>,
) -> u64 {
    let without_prev = match prev_len {
        Some(old) => current.saturating_sub(old),
        None => current,
    };
    match next_len {
        Some(new_len) => without_prev.saturating_add(new_len),
        None => without_prev,
    }
}

/// Pure 64-bit fail-closed quota check (rejects overflow and over-quota additions).
pub(crate) const fn check_quota_limit(current: u64, additional: u64, quota: Option<u64>) -> bool {
    match quota {
        Some(limit) => match current.checked_add(additional) {
            Some(total) => total <= limit,
            None => false,
        },
        None => true,
    }
}

/// Encapsulates O(1) physical byte tracking, quota limits, and aggregate `BlobStorageStats`
/// without holding an unbounded per-chunk map in memory.
#[derive(Default)]
pub(crate) struct ChunkQuotaLedger {
    physical_quota_bytes: Option<u64>,
    stats: BlobStorageStats,
    aborted_staged_chunks: BTreeMap<BlobChunkId, u64>,
    aborted_staged_bytes: u64,
}

impl ChunkQuotaLedger {
    pub(crate) fn from_total_bytes(physical_bytes: u64) -> Self {
        Self {
            physical_quota_bytes: None,
            stats: BlobStorageStats {
                logical_bytes: 0,
                physical_bytes,
            },
            aborted_staged_chunks: BTreeMap::new(),
            aborted_staged_bytes: 0,
        }
    }

    pub(crate) fn physical_quota_bytes(&self) -> Option<u64> {
        self.physical_quota_bytes
    }

    pub(crate) fn disk_physical_bytes(&self) -> u64 {
        self.stats
            .physical_bytes
            .saturating_add(self.aborted_staged_bytes)
    }

    pub(crate) fn preview_disk_physical_bytes(&self, next_active_physical: u64) -> u64 {
        next_active_physical.saturating_add(self.aborted_staged_bytes)
    }

    pub(crate) fn check_current_quota(&self) -> Result<(), NodeError> {
        if !check_quota_limit(self.stats.physical_bytes, 0, self.physical_quota_bytes) {
            return Err(NodeError::QuotaExceeded);
        }
        Ok(())
    }

    pub(crate) fn check_additional_bytes(&self, additional_physical: u64) -> Result<(), NodeError> {
        if !check_quota_limit(
            self.stats.physical_bytes,
            additional_physical,
            self.physical_quota_bytes,
        ) {
            return Err(NodeError::QuotaExceeded);
        }
        Ok(())
    }

    pub(crate) fn apply_chunk_size_change(&mut self, prev_len: Option<u64>, next_len: Option<u64>) {
        self.stats.physical_bytes =
            update_physical_bytes(self.stats.physical_bytes, prev_len, next_len);
    }

    pub(crate) fn set_physical_bytes(&mut self, physical_bytes: u64) {
        self.stats.physical_bytes = physical_bytes;
    }

    pub(crate) fn reclaim_aborted_session_chunks(&mut self, chunks: BTreeMap<BlobChunkId, u64>) {
        for (cid, len) in chunks {
            if self.aborted_staged_chunks.insert(cid, len).is_none() {
                self.aborted_staged_bytes = self.aborted_staged_bytes.saturating_add(len);
                self.stats.physical_bytes = self.stats.physical_bytes.saturating_sub(len);
            }
        }
    }

    pub(crate) fn preview_gc_deletion(
        &self,
        deleted_sizes: &BTreeMap<BlobChunkId, u64>,
    ) -> (u64, u64) {
        let mut committed_freed = 0u64;
        let mut aborted_freed = 0u64;
        for (cid, sz) in deleted_sizes {
            if let Some(aborted_len) = self.aborted_staged_chunks.get(cid) {
                aborted_freed = aborted_freed.saturating_add(*aborted_len);
            } else {
                committed_freed = committed_freed.saturating_add(*sz);
            }
        }
        let next_active =
            update_physical_bytes(self.stats.physical_bytes, Some(committed_freed), None);
        let next_aborted = self.aborted_staged_bytes.saturating_sub(aborted_freed);
        (next_active, next_active.saturating_add(next_aborted))
    }

    pub(crate) fn apply_gc_deletion(&mut self, deleted_sizes: &BTreeMap<BlobChunkId, u64>) {
        for (cid, sz) in deleted_sizes {
            if let Some(aborted_len) = self.aborted_staged_chunks.remove(cid) {
                self.aborted_staged_bytes = self.aborted_staged_bytes.saturating_sub(aborted_len);
            } else {
                self.stats.physical_bytes =
                    update_physical_bytes(self.stats.physical_bytes, Some(*sz), None);
            }
        }
    }

    pub(crate) fn claim_aborted_chunk_if_present(&mut self, cid: BlobChunkId) -> Option<u64> {
        if let Some(len) = self.aborted_staged_chunks.remove(&cid) {
            self.aborted_staged_bytes = self.aborted_staged_bytes.saturating_sub(len);
            self.stats.physical_bytes = self.stats.physical_bytes.saturating_add(len);
            Some(len)
        } else {
            None
        }
    }

    pub(crate) fn add_logical_bytes(&mut self, logical: u64) {
        self.stats.logical_bytes = self.stats.logical_bytes.saturating_add(logical);
    }

    pub(crate) fn set_quota(&mut self, quota: Option<u64>) {
        self.physical_quota_bytes = quota;
    }

    pub(crate) fn stats(&self) -> BlobStorageStats {
        self.stats
    }
}

struct LeaseReleaseGuard<'a> {
    node: &'a LocalNode,
    lease_id: Option<LeaseId>,
}

impl<'a> LeaseReleaseGuard<'a> {
    fn new(node: &'a LocalNode, lease_id: LeaseId) -> Self {
        Self {
            node,
            lease_id: Some(lease_id),
        }
    }

    fn disarm(&mut self) -> Option<LeaseId> {
        self.lease_id.take()
    }
}

impl Drop for LeaseReleaseGuard<'_> {
    fn drop(&mut self) {
        if let Some(id) = self.lease_id.take()
            && let Ok(mut guard) = self.node.inner.lock()
        {
            let _ = guard.gc.release_object_lease(id);
        }
    }
}

struct SessionWriteGuard<'a> {
    node: &'a LocalNode,
    session: BlobWriteSessionId,
    rollback_tail_len: Option<usize>,
}

impl SessionWriteGuard<'_> {
    fn commit(&mut self) {
        self.rollback_tail_len = None;
    }
}

impl Drop for SessionWriteGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.node.inner.lock()
            && let NodeLifecycle::Unlocked(unlocked) = &mut guard.lifecycle
            && let Some(active) = unlocked.blob_sessions.get_mut(&self.session)
        {
            if let Some(prev_len) = self.rollback_tail_len {
                active.tail.truncate(prev_len);
            }
            active.write_in_progress = false;
        }
    }
}

impl LocalNode {
    pub fn set_physical_quota_bytes(&self, quota: Option<u64>) -> Result<(), NodeError> {
        let mut guard = self.lock_inner()?;
        guard.quota.set_quota(quota);
        Ok(())
    }

    pub fn physical_quota_bytes(&self) -> Result<Option<u64>, NodeError> {
        let guard = self.lock_inner()?;
        Ok(guard.quota.physical_quota_bytes())
    }

    /// Durably updates the local node's physical blob storage quota in `NS_META` and
    /// applies it immediately to the in-memory `ChunkQuotaLedger`.
    pub async fn set_persisted_physical_quota_bytes(
        &self,
        quota: Option<u64>,
    ) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
        }
        let op = match quota {
            Some(limit) => KvWriteOp::Put {
                ns: NS_META,
                key: META_KEY_PHYSICAL_QUOTA_BYTES.to_vec(),
                value: encode_u64_meta(limit),
            },
            None => KvWriteOp::Delete {
                ns: NS_META,
                key: META_KEY_PHYSICAL_QUOTA_BYTES.to_vec(),
            },
        };
        self.persist_batch_durable(vec![op]).await?;
        let mut guard = self.lock_inner()?;
        guard.quota.set_quota(quota);
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(())
    }

    pub fn storage_stats(&self) -> Result<BlobStorageStats, NodeError> {
        let guard = self.lock_inner()?;
        Ok(guard.quota.stats())
    }

    /// Walks `dom.control_ids_topo()` backward to locate the latest key-bearing phase
    /// and derives a domain-separated `DomainIndexKey`.
    fn latest_index_key(
        &self,
        domain: AccessDomainId,
    ) -> Result<(DomainControlId, DomainIndexKey), NodeError> {
        let guard = self.lock_inner()?;
        let dom = guard
            .domains
            .get(&domain)
            .ok_or(KernelError::UnknownDomain)?;
        for cid in dom.control_ids_topo().into_iter().rev() {
            if let Some(secret) = guard.resolve_phase_secret(domain, cid) {
                return Ok((
                    cid,
                    DomainIndexKey::derive_from_phase_secret(domain, secret),
                ));
            }
        }
        Err(KernelError::MissingPhaseSecret.into())
    }

    pub fn begin_blob_write(
        &self,
        domain: AccessDomainId,
        policy: BlobCompressionPolicy,
    ) -> Result<BlobWriteSessionId, NodeError> {
        let mut guard = self.lock_inner()?;
        let _ = guard.unlocked()?;
        let (lease_id, _) = guard.gc.acquire_object_lease(ObjectLease {
            objects: BTreeSet::new(),
            chunks: BTreeSet::new(),
        });
        let unlocked = guard.unlocked_mut()?;
        let id = BlobWriteSessionId(unlocked.next_session_id);
        unlocked.next_session_id = unlocked.next_session_id.saturating_add(1);
        unlocked.blob_sessions.insert(
            id,
            ActiveBlobSession {
                domain,
                policy,
                tail: Vec::new(),
                manifest: StreamingManifestBuilder::new(domain),
                staged_new_chunks: Vec::new(),
                staged_dedup: BTreeMap::new(),
                staged_written_chunks: BTreeMap::new(),
                pending_added_logical: 0,
                lease_id,
                write_in_progress: false,
            },
        );
        Ok(id)
    }

    pub async fn write_blob_chunk(
        &self,
        session: BlobWriteSessionId,
        data: &[u8],
    ) -> Result<(), NodeError> {
        if data.is_empty() {
            return Ok(());
        }
        let max_chunk_usize = usize::try_from(MAX_CHUNK_BYTES)
            .map_err(|_| NodeError::Hal(HalError::Store("MAX_CHUNK_BYTES overflow".into())))?;

        for slice in data.chunks(max_chunk_usize) {
            let (prev_tail_len, needs_flush) = {
                let mut guard = self.lock_inner()?;
                let unlocked = guard.unlocked_mut()?;
                let active = unlocked
                    .blob_sessions
                    .get_mut(&session)
                    .ok_or(NodeError::SessionNotFound)?;
                if active.write_in_progress {
                    return Err(NodeError::Hal(HalError::Busy(
                        "concurrent write_blob_chunk on the same session".into(),
                    )));
                }
                let prev_len = active.tail.len();
                active.tail.extend_from_slice(slice);
                active.write_in_progress = true;
                (prev_len, active.tail.len() >= max_chunk_usize)
            };

            let mut write_guard = SessionWriteGuard {
                node: self,
                session,
                rollback_tail_len: Some(prev_tail_len),
            };
            if needs_flush {
                self.flush_finalized_blob_chunks(session, max_chunk_usize)
                    .await?;
            }
            write_guard.commit();
        }
        Ok(())
    }

    async fn flush_finalized_blob_chunks(
        &self,
        session: BlobWriteSessionId,
        max_chunk_usize: usize,
    ) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let (domain, policy, tail_snapshot, mut staged_manifest) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            let active = unlocked
                .blob_sessions
                .get(&session)
                .ok_or(NodeError::SessionNotFound)?;
            if active.tail.len() < max_chunk_usize {
                return Ok(());
            }
            (
                active.domain,
                active.policy,
                active.tail.clone(),
                StreamingManifestBuilder {
                    domain: active.manifest.domain,
                    leaf_buf: active.manifest.leaf_buf.clone(),
                    levels: active.manifest.levels.clone(),
                },
            )
        };
        let (index_phase, index) = self.latest_index_key(domain)?;

        // Run CPU-intensive FastCDC splitting and chunk fingerprinting completely outside `inner.lock()`.
        let splits = split_fastcdc(&tail_snapshot);
        let mut finalized_slices: Vec<(&[u8], usize, ChunkFingerprint)> = Vec::new();
        for split in splits {
            let split_end = split.offset().saturating_add(split.length());
            let is_finalized = split_end < tail_snapshot.len() || split.length() == max_chunk_usize;
            if !is_finalized {
                break;
            }
            let slice = &tail_snapshot[split.offset()..split_end];
            let fp = index.fingerprint(slice);
            finalized_slices.push((slice, split_end, fp));
        }
        if finalized_slices.is_empty() {
            return Ok(());
        }

        // Briefly acquire lock only to look up candidate fingerprints in the dedup caches and
        // snapshot current physical quota headroom.
        let (prefetched_dedup, quota_base_physical, quota_limit) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            let active = unlocked
                .blob_sessions
                .get(&session)
                .ok_or(NodeError::SessionNotFound)?;
            let mut hits: BTreeMap<ChunkFingerprint, ChunkDescriptor> = BTreeMap::new();
            for (_, _, fp) in &finalized_slices {
                if hits.contains_key(fp) {
                    continue;
                }
                if let Some(desc) = active
                    .staged_dedup
                    .get(&(index_phase, *fp))
                    .or_else(|| unlocked.dedup_index.peek(&(domain, index_phase, *fp)))
                {
                    hits.insert(*fp, desc.clone());
                }
            }
            (
                hits,
                guard.quota.stats().physical_bytes,
                guard.quota.physical_quota_bytes(),
            )
        };

        // Perform all Zstd compression, AEAD sealing, and manifest branch sealing unlocked.
        let mut batch_descs: Vec<ChunkDescriptor> = Vec::new();
        let mut batch_new_writes: Vec<(ChunkDescriptor, ChunkFingerprint, Bytes)> = Vec::new();
        let mut batch_branch_writes: Vec<(BlobChunkId, Bytes)> = Vec::new();
        let mut batch_added_physical: u64 = 0;
        let mut batch_added_logical: u64 = 0;
        let mut consumed_bytes: usize = 0;
        let mut batch_dedup: BTreeMap<ChunkFingerprint, ChunkDescriptor> = BTreeMap::new();

        for (slice, split_end, _) in finalized_slices {
            let mut dek = [0u8; 32];
            let mut nonce_raw = [0u8; 24];
            self.env.fill_random(&mut dek);
            self.env.fill_random(&mut nonce_raw);

            let sealed = seal_chunk(
                &index,
                slice,
                policy,
                |fp| {
                    batch_dedup
                        .get(&fp)
                        .or_else(|| prefetched_dedup.get(&fp))
                        .cloned()
                },
                ChunkKey::from_bytes(dek),
                ObjectNonce::from_bytes(nonce_raw),
            )?;

            match sealed {
                SealedChunk::Fresh {
                    object,
                    descriptor,
                    fingerprint,
                } => {
                    let raw = Bytes::from(object.to_canonical_bytes());
                    let added_physical = raw.len() as u64;
                    if !check_quota_limit(
                        quota_base_physical,
                        batch_added_physical.saturating_add(added_physical),
                        quota_limit,
                    ) {
                        return Err(NodeError::QuotaExceeded);
                    }
                    batch_added_physical = batch_added_physical.saturating_add(added_physical);
                    batch_added_logical =
                        batch_added_logical.saturating_add(descriptor.logical_length());
                    batch_dedup.insert(fingerprint, descriptor.clone());
                    batch_new_writes.push((descriptor.clone(), fingerprint, raw));
                    batch_descs.push(descriptor);
                }
                SealedChunk::Deduplicated { descriptor } => {
                    batch_descs.push(descriptor);
                }
            }
            consumed_bytes = split_end;
        }

        if consumed_bytes == 0 {
            return Ok(());
        }

        staged_manifest.push_chunks(
            batch_descs.clone(),
            &mut batch_branch_writes,
            |dom, node| {
                let mut dek = [0u8; 32];
                let mut nonce_raw = [0u8; 24];
                self.env.fill_random(&mut dek);
                self.env.fill_random(&mut nonce_raw);
                let (obj, bref) = seal_manifest_branch(
                    dom,
                    node,
                    ChunkKey::from_bytes(dek),
                    ObjectNonce::from_bytes(nonce_raw),
                )?;
                let raw = Bytes::from(obj.to_canonical_bytes());
                let added = raw.len() as u64;
                if !check_quota_limit(
                    quota_base_physical,
                    batch_added_physical.saturating_add(added),
                    quota_limit,
                ) {
                    return Err(NodeError::QuotaExceeded);
                }
                batch_added_physical = batch_added_physical.saturating_add(added);
                Ok((bref.chunk_id(), raw, bref))
            },
        )?;
        let next_manifest = Some(staged_manifest);

        let mut written_ids: Vec<BlobChunkId> = batch_new_writes
            .iter()
            .map(|(desc, _, _)| desc.chunk_id())
            .collect();
        written_ids.extend(batch_branch_writes.iter().map(|(cid, _)| *cid));
        let existing_sizes = if !written_ids.is_empty() {
            self.store.blob_chunk_sizes(&written_ids).await?
        } else {
            BTreeMap::new()
        };

        // Re-verify physical quota under lock against authoritative state before touching disk.
        {
            let mut seen_check = existing_sizes.clone();
            let mut net_new_physical: u64 = 0;
            for (desc, _, raw) in &batch_new_writes {
                let new_len = raw.len() as u64;
                if seen_check.insert(desc.chunk_id(), new_len).is_none() {
                    net_new_physical = net_new_physical.saturating_add(new_len);
                }
            }
            for (cid, raw) in &batch_branch_writes {
                let new_len = raw.len() as u64;
                if seen_check.insert(*cid, new_len).is_none() {
                    net_new_physical = net_new_physical.saturating_add(new_len);
                }
            }
            let guard = self.lock_inner()?;
            guard.quota.check_additional_bytes(net_new_physical)?;
        }

        // Only newly created chunk IDs (never pre-existing deduplicated chunks in `existing_sizes`)
        // may be deleted on rollback if the session is invalidated mid-flush.
        let mut newly_written_set = BTreeSet::new();
        let mut newly_written_ids = Vec::new();
        if !written_ids.is_empty() {
            let mut chunk_batch: Vec<(BlobChunkId, Bytes)> = Vec::new();
            for (desc, _, raw) in &batch_new_writes {
                let cid = desc.chunk_id();
                if !existing_sizes.contains_key(&cid) && newly_written_set.insert(cid) {
                    newly_written_ids.push(cid);
                }
                chunk_batch.push((cid, raw.clone()));
            }
            for (cid, raw) in &batch_branch_writes {
                if !existing_sizes.contains_key(cid) && newly_written_set.insert(*cid) {
                    newly_written_ids.push(*cid);
                }
                chunk_batch.push((*cid, raw.clone()));
            }
            self.put_blob_chunks_guarded(chunk_batch).await?;
        }

        let commit_err: Option<NodeError> = {
            let mut guard = self.lock_inner()?;
            match &guard.lifecycle {
                NodeLifecycle::Unlocked(unlocked) => {
                    if let Some(lease_id) = unlocked.blob_sessions.get(&session).map(|s| s.lease_id)
                    {
                        let _ = guard.gc.extend_object_lease_chunks(
                            lease_id,
                            batch_descs
                                .iter()
                                .map(|d| d.chunk_id())
                                .chain(batch_branch_writes.iter().map(|(cid, _)| *cid)),
                        );
                        let mut seen_written: BTreeMap<BlobChunkId, u64> = existing_sizes;
                        let mut newly_recorded: Vec<(ChunkFingerprint, ChunkDescriptor)> =
                            Vec::new();
                        let mut session_created_chunks: Vec<(BlobChunkId, u64)> = Vec::new();
                        for (desc, fp, raw) in batch_new_writes {
                            let cid = desc.chunk_id();
                            let new_len = raw.len() as u64;
                            let prev = seen_written.insert(cid, new_len);
                            if prev.is_some() {
                                let _ = guard.quota.claim_aborted_chunk_if_present(cid);
                            } else {
                                session_created_chunks.push((cid, new_len));
                            }
                            guard.quota.apply_chunk_size_change(prev, Some(new_len));
                            newly_recorded.push((fp, desc));
                        }
                        for (cid, raw) in batch_branch_writes {
                            let new_len = raw.len() as u64;
                            let prev = seen_written.insert(cid, new_len);
                            if prev.is_some() {
                                let _ = guard.quota.claim_aborted_chunk_if_present(cid);
                            } else {
                                session_created_chunks.push((cid, new_len));
                            }
                            guard.quota.apply_chunk_size_change(prev, Some(new_len));
                        }
                        if let Ok(unlocked_mut) = guard.unlocked_mut()
                            && let Some(active) = unlocked_mut.blob_sessions.get_mut(&session)
                        {
                            active.tail.drain(..consumed_bytes);
                            if let Some(updated_manifest) = next_manifest {
                                active.manifest = updated_manifest;
                            }
                            for (fp, desc) in newly_recorded {
                                active.staged_dedup.insert((index_phase, fp), desc.clone());
                                active.staged_new_chunks.push((index_phase, fp, desc));
                            }
                            for (cid, len) in session_created_chunks {
                                active.staged_written_chunks.insert(cid, len);
                            }
                            active.pending_added_logical = active
                                .pending_added_logical
                                .saturating_add(batch_added_logical);
                        }
                        None
                    } else {
                        Some(NodeError::SessionNotFound)
                    }
                }
                NodeLifecycle::Uninitialized | NodeLifecycle::Locked => Some(NodeError::Locked),
            }
        };
        if let Some(err) = commit_err {
            if !newly_written_ids.is_empty() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup of newly staged chunks after session invalidated mid-stream"
                )]
                let _ = self.store.delete_blob_chunks(&newly_written_ids).await;
            }
            return Err(err);
        }
        Ok(())
    }

    pub fn abort_blob_write(&self, session: BlobWriteSessionId) -> Result<(), NodeError> {
        let mut guard = self.lock_inner()?;
        let removed = match &mut guard.lifecycle {
            NodeLifecycle::Unlocked(unlocked) => unlocked.blob_sessions.remove(&session),
            NodeLifecycle::Uninitialized | NodeLifecycle::Locked => None,
        };
        if let Some(active) = removed {
            let _ = guard.gc.release_object_lease(active.lease_id);
            guard
                .quota
                .reclaim_aborted_session_chunks(active.staged_written_chunks);
        }
        Ok(())
    }

    pub async fn commit_blob_write(
        &self,
        session: BlobWriteSessionId,
    ) -> Result<(BlobRef, LeaseId), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let mut active = {
            let mut guard = self.lock_inner()?;
            let unlocked = guard.unlocked_mut()?;
            if unlocked
                .blob_sessions
                .get(&session)
                .is_some_and(|s| s.write_in_progress)
            {
                return Err(NodeError::Hal(HalError::Busy(
                    "cannot commit blob session while write_blob_chunk is in progress".into(),
                )));
            }
            unlocked
                .blob_sessions
                .remove(&session)
                .ok_or(NodeError::SessionNotFound)?
        };
        let mut lease_guard = LeaseReleaseGuard::new(self, active.lease_id);

        let (index_phase, index) = self.latest_index_key(active.domain)?;
        // Run FastCDC splitting and chunk fingerprinting completely outside `inner.lock()`.
        let splits = split_fastcdc(&active.tail);
        let tail_slices: Vec<(&[u8], ChunkFingerprint)> = splits
            .into_iter()
            .map(|split| {
                let slice = &active.tail[split.offset()..split.offset() + split.length()];
                let fp = index.fingerprint(slice);
                (slice, fp)
            })
            .collect();

        // Briefly lock only to query candidate fingerprints in `dedup_index` and snapshot quota.
        let (prefetched_dedup, quota_base_physical, quota_limit) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            let mut hits: BTreeMap<ChunkFingerprint, ChunkDescriptor> = BTreeMap::new();
            for (_, fp) in &tail_slices {
                if hits.contains_key(fp) || active.staged_dedup.contains_key(&(index_phase, *fp)) {
                    continue;
                }
                if let Some(desc) = unlocked
                    .dedup_index
                    .peek(&(active.domain, index_phase, *fp))
                {
                    hits.insert(*fp, desc.clone());
                }
            }
            (
                hits,
                guard.quota.stats().physical_bytes,
                guard.quota.physical_quota_bytes(),
            )
        };

        let mut final_new_writes: Vec<(ChunkDescriptor, ChunkFingerprint, Bytes)> = Vec::new();
        let mut final_branch_writes: Vec<(BlobChunkId, Bytes)> = Vec::new();
        let mut final_tail_descs: Vec<ChunkDescriptor> = Vec::new();
        let mut final_added_physical: u64 = 0;
        let mut final_added_logical: u64 = 0;

        // Run all Zstd compression, AEAD sealing, and manifest finishing unlocked.
        let commit_res: Result<BlobRef, NodeError> = (|| {
            for (slice, _) in tail_slices {
                let mut dek = [0u8; 32];
                let mut nonce_raw = [0u8; 24];
                self.env.fill_random(&mut dek);
                self.env.fill_random(&mut nonce_raw);

                let sealed = seal_chunk(
                    &index,
                    slice,
                    active.policy,
                    |fp| {
                        active
                            .staged_dedup
                            .get(&(index_phase, fp))
                            .or_else(|| prefetched_dedup.get(&fp))
                            .cloned()
                    },
                    ChunkKey::from_bytes(dek),
                    ObjectNonce::from_bytes(nonce_raw),
                )?;

                match sealed {
                    SealedChunk::Fresh {
                        object,
                        descriptor,
                        fingerprint,
                    } => {
                        let raw = Bytes::from(object.to_canonical_bytes());
                        let added_physical = raw.len() as u64;
                        if !check_quota_limit(
                            quota_base_physical,
                            final_added_physical.saturating_add(added_physical),
                            quota_limit,
                        ) {
                            return Err(NodeError::QuotaExceeded);
                        }
                        final_added_physical = final_added_physical.saturating_add(added_physical);
                        final_added_logical =
                            final_added_logical.saturating_add(descriptor.logical_length());
                        active
                            .staged_dedup
                            .insert((index_phase, fingerprint), descriptor.clone());
                        final_new_writes.push((descriptor.clone(), fingerprint, raw));
                        final_tail_descs.push(descriptor);
                    }
                    SealedChunk::Deduplicated { descriptor } => {
                        final_tail_descs.push(descriptor);
                    }
                }
            }

            let seal_branch =
                |dom: AccessDomainId,
                 node: &ManifestBranchNodeV1,
                 added_phys: &mut u64|
                 -> Result<(BlobChunkId, Bytes, ManifestBranchRef), NodeError> {
                    let mut dek = [0u8; 32];
                    let mut nonce_raw = [0u8; 24];
                    self.env.fill_random(&mut dek);
                    self.env.fill_random(&mut nonce_raw);
                    let (obj, bref) = seal_manifest_branch(
                        dom,
                        node,
                        ChunkKey::from_bytes(dek),
                        ObjectNonce::from_bytes(nonce_raw),
                    )?;
                    let raw = Bytes::from(obj.to_canonical_bytes());
                    let added = raw.len() as u64;
                    if !check_quota_limit(
                        quota_base_physical,
                        added_phys.saturating_add(added),
                        quota_limit,
                    ) {
                        return Err(NodeError::QuotaExceeded);
                    }
                    *added_phys = added_phys.saturating_add(added);
                    Ok((bref.chunk_id(), raw, bref))
                };

            let manifest = active.manifest;
            let mut manifest = manifest;
            manifest.push_chunks(
                final_tail_descs.clone(),
                &mut final_branch_writes,
                |dom, node| seal_branch(dom, node, &mut final_added_physical),
            )?;
            manifest.finish(&mut final_branch_writes, |dom, node| {
                seal_branch(dom, node, &mut final_added_physical)
            })
        })();

        let blob_ref = match commit_res {
            Ok(bref) => bref,
            Err(err) => {
                // Session was removed from `blob_sessions`; reconcile any earlier staged chunks
                // back from the quota ledger just like `abort_blob_write`.
                if let Ok(mut guard) = self.lock_inner() {
                    guard
                        .quota
                        .reclaim_aborted_session_chunks(active.staged_written_chunks);
                }
                return Err(err);
            }
        };

        self.check_commit_healthy()?;
        let mut final_ids: Vec<BlobChunkId> = final_new_writes
            .iter()
            .map(|(desc, _, _)| desc.chunk_id())
            .collect();
        final_ids.extend(final_branch_writes.iter().map(|(cid, _)| *cid));
        let mut seen_written = if !final_ids.is_empty() {
            self.store.blob_chunk_sizes(&final_ids).await?
        } else {
            BTreeMap::new()
        };

        let (next_physical_bytes, next_disk_physical_bytes) = {
            let guard = self.lock_inner()?;
            let mut check_seen = seen_written.clone();
            let mut net_new_physical: u64 = 0;
            for (desc, _, raw) in &final_new_writes {
                let new_len = raw.len() as u64;
                if check_seen.insert(desc.chunk_id(), new_len).is_none() {
                    net_new_physical = net_new_physical.saturating_add(new_len);
                }
            }
            for (cid, raw) in &final_branch_writes {
                let new_len = raw.len() as u64;
                if check_seen.insert(*cid, new_len).is_none() {
                    net_new_physical = net_new_physical.saturating_add(new_len);
                }
            }
            if let Err(err) = guard.quota.check_additional_bytes(net_new_physical) {
                drop(guard);
                if let Ok(mut g) = self.lock_inner() {
                    g.quota
                        .reclaim_aborted_session_chunks(active.staged_written_chunks);
                }
                return Err(err);
            }
            let mut total = guard.quota.stats().physical_bytes;
            for (desc, _, raw) in &final_new_writes {
                let new_len = raw.len() as u64;
                let prev = seen_written.insert(desc.chunk_id(), new_len);
                total = update_physical_bytes(total, prev, Some(new_len));
            }
            for (cid, raw) in &final_branch_writes {
                let new_len = raw.len() as u64;
                let prev = seen_written.insert(*cid, new_len);
                total = update_physical_bytes(total, prev, Some(new_len));
            }
            let disk_total = guard.quota.preview_disk_physical_bytes(total);
            (total, disk_total)
        };

        if !final_new_writes.is_empty() || !final_branch_writes.is_empty() {
            let mut chunk_batch: Vec<(BlobChunkId, Bytes)> = final_new_writes
                .iter()
                .map(|(desc, _, raw)| (desc.chunk_id(), raw.clone()))
                .collect();
            chunk_batch.extend(final_branch_writes.iter().cloned());
            self.put_blob_chunks_guarded(chunk_batch).await?;
        }

        self.persist_batch_durable(vec![KvWriteOp::Put {
            ns: NS_META,
            key: META_KEY_PHYSICAL_BLOB_BYTES.to_vec(),
            value: encode_u64_meta(next_disk_physical_bytes),
        }])
        .await?;

        let total_added_logical = active
            .pending_added_logical
            .saturating_add(final_added_logical);
        let committed_lease = {
            let mut guard = self.lock_inner()?;
            if !matches!(guard.lifecycle, NodeLifecycle::Unlocked(_))
                || !guard.gc.extend_object_lease_chunks(
                    active.lease_id,
                    final_tail_descs
                        .iter()
                        .map(|d| d.chunk_id())
                        .chain(final_branch_writes.iter().map(|(cid, _)| *cid))
                        .chain(blob_ref.chunk_ids()),
                )
            {
                return Err(NodeError::Locked);
            }
            guard.quota.add_logical_bytes(total_added_logical);
            guard.quota.set_physical_bytes(next_physical_bytes);
            let unlocked = guard.unlocked_mut()?;
            for (phase, fp, desc) in active.staged_new_chunks {
                unlocked
                    .dedup_index
                    .insert((active.domain, phase, fp), desc);
            }
            for (desc, fp, _) in final_new_writes {
                unlocked
                    .dedup_index
                    .insert((active.domain, index_phase, fp), desc);
            }
            lease_guard.disarm().ok_or(NodeError::Locked)?
        };
        Ok((blob_ref, committed_lease))
    }

    /// Traverses ONLY the `ManifestBranch` nodes and leaf `ChunkDescriptor`s intersecting
    /// `[offset, offset + len)`, returning the exact missing `BlobChunkId`s needed to advance
    /// range-selective reading by one Merkle level (or complete all intersecting leaf chunks).
    pub async fn missing_blob_range_chunks(
        &self,
        blob: &BlobRef,
        offset: u64,
        len: u64,
    ) -> Result<Vec<BlobChunkId>, NodeError> {
        if !self.is_unlocked() {
            return Err(NodeError::Locked);
        }
        blob.validate()?;
        let end = offset
            .checked_add(len)
            .ok_or(KernelError::InvalidBlobRange)?;
        if end > blob.total_logical_length() || len > MAX_READ_BLOB_RANGE_BYTES {
            return Err(KernelError::InvalidBlobRange.into());
        }
        if len == 0 {
            return Ok(Vec::new());
        }

        let mut missing_branches = BTreeSet::new();
        let mut candidate_leaves = Vec::new();
        let mut planned_chunks: usize = 0;

        let mut collect_leaf =
            |leaf_start: u64, chunks: &[ChunkDescriptor]| -> Result<(), NodeError> {
                let mut cursor = leaf_start;
                for chunk in chunks {
                    let chunk_start = cursor;
                    let chunk_end = chunk_start
                        .checked_add(chunk.logical_length())
                        .ok_or(KernelError::InvalidBlobRange)?;
                    cursor = chunk_end;

                    if chunk_start >= end {
                        break;
                    }
                    let overlap_start = chunk_start.max(offset);
                    let overlap_end = chunk_end.min(end);
                    if overlap_start < overlap_end {
                        if planned_chunks >= MAX_READ_BLOB_PLAN_CHUNKS {
                            return Err(KernelError::QuotaExceeded.into());
                        }
                        planned_chunks = planned_chunks.saturating_add(1);
                        candidate_leaves.push(chunk.chunk_id());
                    }
                }
                Ok(())
            };

        match blob.manifest() {
            BlobManifestV1::Inline(chunks) => {
                collect_leaf(0, chunks)?;
            }
            BlobManifestV1::Tree(root) => {
                let mut stack: Vec<(u64, ManifestBranchRef)> = vec![(0, (**root).clone())];
                let mut branch_visits: usize = 0;
                while let Some((node_start, branch_ref)) = stack.pop() {
                    let node_end = node_start
                        .checked_add(branch_ref.subtree_logical_length())
                        .ok_or(KernelError::InvalidBlobRange)?;
                    if node_start >= end || node_end <= offset {
                        continue;
                    }
                    branch_visits = branch_visits.saturating_add(1);
                    if branch_visits > MAX_READ_BLOB_BRANCH_VISITS {
                        return Err(KernelError::QuotaExceeded.into());
                    }
                    let Some(raw) = self.store.get_blob_chunk(branch_ref.chunk_id()).await? else {
                        missing_branches.insert(branch_ref.chunk_id());
                        continue;
                    };
                    let obj =
                        CipherObjectV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
                    let node = open_manifest_branch(blob.domain(), &branch_ref, &obj)?;
                    match node {
                        ManifestBranchNodeV1::Leaf(chunks) => {
                            collect_leaf(node_start, &chunks)?;
                        }
                        ManifestBranchNodeV1::Internal(children) => {
                            let rev_spans =
                                replica_kernel::blob::plan_internal_branch_children_reverse(
                                    node_start, offset, end, &children,
                                )?;
                            for (c_start, idx) in rev_spans {
                                stack.push((c_start, children[idx].clone()));
                            }
                        }
                    }
                }
            }
        }

        if !candidate_leaves.is_empty() {
            let present = self.store.has_blob_chunks(&candidate_leaves).await?;
            for cid in candidate_leaves {
                if !present.contains(&cid) {
                    missing_branches.insert(cid);
                }
            }
        }
        Ok(missing_branches.into_iter().collect())
    }

    pub async fn read_blob_range(
        &self,
        blob: &BlobRef,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, NodeError> {
        if !self.is_unlocked() {
            return Err(NodeError::Locked);
        }
        blob.validate()?;
        let end = offset
            .checked_add(len)
            .ok_or(KernelError::InvalidBlobRange)?;
        if end > blob.total_logical_length() || len > MAX_READ_BLOB_RANGE_BYTES {
            return Err(KernelError::InvalidBlobRange.into());
        }
        if len == 0 {
            return Ok(Vec::new());
        }

        let mut plan: Vec<(ChunkDescriptor, usize, usize)> = Vec::new();

        let mut plan_leaf =
            |leaf_start: u64, chunks: &[ChunkDescriptor]| -> Result<(), NodeError> {
                let mut cursor = leaf_start;
                for chunk in chunks {
                    let chunk_start = cursor;
                    let chunk_end = chunk_start
                        .checked_add(chunk.logical_length())
                        .ok_or(KernelError::InvalidBlobRange)?;
                    cursor = chunk_end;

                    if chunk_start >= end {
                        break;
                    }
                    let overlap_start = chunk_start.max(offset);
                    let overlap_end = chunk_end.min(end);
                    if overlap_start < overlap_end {
                        if plan.len() >= MAX_READ_BLOB_PLAN_CHUNKS {
                            return Err(KernelError::QuotaExceeded.into());
                        }
                        let rel_start = usize::try_from(overlap_start - chunk_start)
                            .map_err(|_| KernelError::InvalidBlobRange)?;
                        let rel_end = usize::try_from(overlap_end - chunk_start)
                            .map_err(|_| KernelError::InvalidBlobRange)?;
                        plan.push((chunk.clone(), rel_start, rel_end));
                    }
                }
                Ok(())
            };

        match blob.manifest() {
            BlobManifestV1::Inline(chunks) => {
                plan_leaf(0, chunks)?;
            }
            BlobManifestV1::Tree(root) => {
                let mut stack: Vec<(u64, ManifestBranchRef)> = vec![(0, (**root).clone())];
                let mut branch_visits: usize = 0;
                while let Some((node_start, branch_ref)) = stack.pop() {
                    let node_end = node_start
                        .checked_add(branch_ref.subtree_logical_length())
                        .ok_or(KernelError::InvalidBlobRange)?;
                    if node_start >= end || node_end <= offset {
                        continue;
                    }
                    branch_visits = branch_visits.saturating_add(1);
                    if branch_visits > MAX_READ_BLOB_BRANCH_VISITS {
                        return Err(KernelError::QuotaExceeded.into());
                    }
                    let raw = self
                        .store
                        .get_blob_chunk(branch_ref.chunk_id())
                        .await?
                        .ok_or(KernelError::MissingBlobChunk)?;
                    let obj =
                        CipherObjectV1::from_canonical_bytes(&raw).map_err(KernelError::from)?;
                    let node = open_manifest_branch(blob.domain(), &branch_ref, &obj)?;
                    match node {
                        ManifestBranchNodeV1::Leaf(chunks) => {
                            plan_leaf(node_start, &chunks)?;
                        }
                        ManifestBranchNodeV1::Internal(children) => {
                            let rev_spans =
                                replica_kernel::blob::plan_internal_branch_children_reverse(
                                    node_start, offset, end, &children,
                                )?;
                            for (c_start, idx) in rev_spans {
                                stack.push((c_start, children[idx].clone()));
                            }
                        }
                    }
                }
            }
        }

        let out_cap = usize::try_from(len).map_err(|_| KernelError::InvalidBlobRange)?;
        let mut out = Vec::new();
        out.try_reserve(out_cap)
            .map_err(|_| KernelError::QuotaExceeded)?;
        for (chunk, rel_start, rel_end) in plan {
            let bytes = self
                .store
                .get_blob_chunk(chunk.chunk_id())
                .await?
                .ok_or(KernelError::MissingBlobChunk)?;
            let obj = CipherObjectV1::from_canonical_bytes(&bytes).map_err(KernelError::from)?;
            let plain = open_chunk(blob.domain(), &chunk, &obj)?;
            let slice = plain
                .get(rel_start..rel_end)
                .ok_or(KernelError::InvalidBlobRange)?;
            out.extend_from_slice(slice);
        }
        Ok(out)
    }

    pub async fn get_raw_blob_chunk(&self, id: BlobChunkId) -> Result<Option<Bytes>, NodeError> {
        Ok(self.store.get_blob_chunk(id).await?)
    }

    pub async fn put_raw_blob_chunk(&self, id: BlobChunkId, bytes: Bytes) -> Result<(), NodeError> {
        let obj = CipherObjectV1::from_canonical_bytes(&bytes).map_err(KernelError::from)?;
        if obj.id() != id {
            return Err(KernelError::Core(CoreError::AeadDecryptFailed).into());
        }
        let dom = obj.header().domain_id();
        let added_physical = bytes.len() as u64;
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let already_present = !self.store.has_blob_chunks(&[id]).await?.is_empty();
        let (next_physical_bytes, next_disk_physical_bytes, store_id, master_key_opt) = {
            let guard = self.lock_inner()?;
            let mk = guard.unlocked().ok().map(|u| u.master_key.clone());
            if already_present {
                (
                    guard.quota.stats().physical_bytes,
                    guard.quota.disk_physical_bytes(),
                    guard.store_id,
                    mk,
                )
            } else {
                guard.quota.check_additional_bytes(added_physical)?;
                let next = update_physical_bytes(
                    guard.quota.stats().physical_bytes,
                    None,
                    Some(added_physical),
                );
                let next_disk = guard.quota.preview_disk_physical_bytes(next);
                (next, next_disk, guard.store_id, mk)
            }
        };

        if !already_present {
            self.put_blob_chunk_guarded(id, bytes).await?;
        }

        let mut kv_ops = Vec::new();
        if !already_present {
            kv_ops.push(KvWriteOp::Put {
                ns: NS_META,
                key: META_KEY_PHYSICAL_BLOB_BYTES.to_vec(),
                value: encode_u64_meta(next_disk_physical_bytes),
            });
        }
        if let Some(master_key) = master_key_opt.as_ref() {
            let pkey = pending_manifest_key(dom, id);
            if let Some(sealed_ref) = self.store.get(NS_PENDING_MANIFEST_INDEX, &pkey).await? {
                let branch_ref =
                    unseal_pending_manifest_row(master_key, &store_id, dom, id, &sealed_ref)?;
                kv_ops.push(KvWriteOp::Delete {
                    ns: NS_PENDING_MANIFEST_INDEX,
                    key: pkey,
                });
                let mut tree_deltas = BTreeMap::new();
                self.plan_tree_manifest_index_delta(
                    dom,
                    &[branch_ref],
                    1,
                    &store_id,
                    master_key,
                    &mut tree_deltas,
                    &mut kv_ops,
                )
                .await?;
                self.append_tree_blob_owner_kv_ops(&tree_deltas, &mut kv_ops)
                    .await?;
            }
        }
        if !kv_ops.is_empty() {
            self.persist_batch_durable(kv_ops).await?;
        } else if !already_present {
            self.flush_durable_guarded().await?;
        }

        if !already_present {
            let mut guard = self.lock_inner()?;
            guard.quota.set_physical_bytes(next_physical_bytes);
        }
        Ok(())
    }

    /// Validates, deduplicates, quota-checks, and persists a batch of raw `CipherObjectV1` blob
    /// chunks in a single guarded write + durable metadata commit (including batch expansion of
    /// any newly satisfied pending manifest branches). Returns the number of newly persisted chunks.
    pub async fn put_raw_blob_chunks_batch(
        &self,
        chunks: Vec<(BlobChunkId, Bytes)>,
    ) -> Result<usize, NodeError> {
        if chunks.is_empty() {
            return Ok(0);
        }

        // Verify canonical ciphertext framing & content-addressed IDs outside all locks.
        let mut unique: BTreeMap<BlobChunkId, (AccessDomainId, Bytes)> = BTreeMap::new();
        for (id, bytes) in chunks {
            if unique.contains_key(&id) {
                continue;
            }
            let obj = CipherObjectV1::from_canonical_bytes(&bytes).map_err(KernelError::from)?;
            if obj.id() != id {
                return Err(KernelError::Core(CoreError::AeadDecryptFailed).into());
            }
            let dom = obj.header().domain_id();
            unique.insert(id, (dom, bytes));
        }

        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;

        let all_ids: Vec<BlobChunkId> = unique.keys().copied().collect();
        let already_present = self.store.has_blob_chunks(&all_ids).await?;

        let mut new_chunks: Vec<(BlobChunkId, Bytes)> = Vec::new();
        let mut added_physical: u64 = 0;
        for (id, (_, bytes)) in &unique {
            if !already_present.contains(id) {
                added_physical = added_physical.saturating_add(bytes.len() as u64);
                new_chunks.push((*id, bytes.clone()));
            }
        }
        let added_count = new_chunks.len();

        let (next_physical_bytes, next_disk_physical_bytes, store_id, master_key_opt) = {
            let guard = self.lock_inner()?;
            let mk = guard.unlocked().ok().map(|u| u.master_key.clone());
            if added_count == 0 {
                (
                    guard.quota.stats().physical_bytes,
                    guard.quota.disk_physical_bytes(),
                    guard.store_id,
                    mk,
                )
            } else {
                guard.quota.check_additional_bytes(added_physical)?;
                let next = update_physical_bytes(
                    guard.quota.stats().physical_bytes,
                    None,
                    Some(added_physical),
                );
                let next_disk = guard.quota.preview_disk_physical_bytes(next);
                (next, next_disk, guard.store_id, mk)
            }
        };

        if !new_chunks.is_empty() {
            self.put_blob_chunks_guarded(new_chunks).await?;
        }

        let mut kv_ops = Vec::new();
        if added_count > 0 {
            kv_ops.push(KvWriteOp::Put {
                ns: NS_META,
                key: META_KEY_PHYSICAL_BLOB_BYTES.to_vec(),
                value: encode_u64_meta(next_disk_physical_bytes),
            });
        }

        if let Some(master_key) = master_key_opt.as_ref() {
            let pkey_meta: Vec<(AccessDomainId, BlobChunkId)> =
                unique.iter().map(|(id, (dom, _))| (*dom, *id)).collect();
            let pkeys: Vec<Vec<u8>> = pkey_meta
                .iter()
                .map(|(dom, id)| pending_manifest_key(*dom, *id))
                .collect();
            let pending_rows = self
                .store
                .multi_get(NS_PENDING_MANIFEST_INDEX, &pkeys)
                .await?;

            let mut by_domain: BTreeMap<AccessDomainId, Vec<ManifestBranchRef>> = BTreeMap::new();
            for (((dom, id), pkey), row) in pkey_meta.into_iter().zip(pkeys).zip(pending_rows) {
                if let Some(sealed_ref) = row {
                    let branch_ref =
                        unseal_pending_manifest_row(master_key, &store_id, dom, id, &sealed_ref)?;
                    kv_ops.push(KvWriteOp::Delete {
                        ns: NS_PENDING_MANIFEST_INDEX,
                        key: pkey,
                    });
                    by_domain.entry(dom).or_default().push(branch_ref);
                }
            }

            if !by_domain.is_empty() {
                let mut tree_deltas = BTreeMap::new();
                for (dom, branch_refs) in by_domain {
                    self.plan_tree_manifest_index_delta(
                        dom,
                        &branch_refs,
                        1,
                        &store_id,
                        master_key,
                        &mut tree_deltas,
                        &mut kv_ops,
                    )
                    .await?;
                }
                self.append_tree_blob_owner_kv_ops(&tree_deltas, &mut kv_ops)
                    .await?;
            }
        }

        if !kv_ops.is_empty() {
            self.persist_batch_durable(kv_ops).await?;
        } else if added_count > 0 {
            self.flush_durable_guarded().await?;
        }

        if added_count > 0 {
            let mut guard = self.lock_inner()?;
            guard.quota.set_physical_bytes(next_physical_bytes);
        }
        Ok(added_count)
    }

    pub async fn has_blob_chunks(
        &self,
        ids: &[BlobChunkId],
    ) -> Result<BTreeSet<BlobChunkId>, NodeError> {
        Ok(self.store.has_blob_chunks(ids).await?)
    }
}
