//! Single-node conservative garbage collection (`RetentionPin`, `ObjectLease`, and
//! resumable step-bounded Mark-Commit-Sweep over `NS_OBJECTS`).
//!
//! Safety laws:
//! - Fail-closed monotonic clock TTL for `RetentionPin`: immune to wall-clock forward/backward
//!   jumps and never advances across crashes/reboots (`boot_epoch` re-anchoring).
//! - Monotonic TTL non-truncation (`merge_retention_pin_ttl`): upserting a pin NEVER shrinks an
//!   active pin's remaining monotonic TTL.
//! - Five protected root sets re-verified atomically inside `write_sweep_gate` before physical
//!   blob deletion: reachable `DomainRoot` objects (or all domain objects when `domain_roots` is
//!   empty), active `RetentionPin`s, `history_retained_chunks`, `ObjectLease`s, and `LocalWork`s.

use std::collections::{BTreeMap, BTreeSet};
use std::num::{NonZeroU32, NonZeroU64};

use bytes::Bytes;
use replica_kernel::{
    AccessDomainId, BlobChunkId, CipherObjectV1, Decoder, Encoder, KernelError,
    ManifestBranchNodeV1, ManifestBranchRef, ObjectId, RecordId, RetentionRef, SchemaVersion,
    WireValue, derive_content_hash, open_manifest_branch,
};

use crate::blob_store::update_physical_bytes;
use crate::hal::{HalError, KeyRange, KvWriteOp};
use crate::lifecycle::{LocalNode, NodeError, NodeLifecycle};
use crate::local_kv::FabricKvOp;
use crate::store_schema::{
    META_KEY_PHYSICAL_BLOB_BYTES, NS_BLOB_REFCOUNTS, NS_META, NS_PENDING_MANIFEST_INDEX,
    NS_RETENTION_PINS, NS_TREE_BLOB_OWNERS, blob_refcount_key, decode_retention_pin,
    encode_retention_pin, encode_u64_meta, tree_blob_owner_key,
};

/// Domain-agnostic or domain-scoped persistent retention pin with Fail-Closed Monotonic Clock TTL.
/// Immune to wall-clock forward/backward jumps and never trusts wall-clock across crash/reboot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetentionPin {
    pub pin_id: RecordId,
    /// Optional owning domain tag. When `Some(domain)` and `protected_chunks` is empty, the pin
    /// acts as a compact domain-scoped retention pin protecting chunks of `domain` without
    /// per-chunk enumeration, and is purged in O(1) by `forget_domain(domain)`.
    pub domain: Option<AccessDomainId>,
    pub protected_chunks: BTreeSet<BlobChunkId>,
    pub remaining_ttl_ms: u64,
    pub checkpoint_boot_epoch: u64,
    pub checkpoint_mono_ms: u64,
}

impl RetentionPin {
    pub const fn domain(&self) -> Option<AccessDomainId> {
        self.domain
    }

    pub fn belongs_to_domain(&self, domain: AccessDomainId) -> bool {
        self.domain == Some(domain)
    }

    pub fn is_domain_scoped(&self) -> bool {
        self.domain.is_some() && self.protected_chunks.is_empty()
    }
    /// Returns remaining protected duration in ms at `(current_boot_epoch, current_mono_ms)`.
    /// Fail-closed across crashes (`current_boot_epoch != checkpoint_boot_epoch`): preserves full
    /// persisted `remaining_ttl_ms` until re-anchored and elapsed monotonically in the new boot.
    pub fn remaining_at(&self, current_boot_epoch: u64, current_mono_ms: u64) -> u64 {
        if self.remaining_ttl_ms == 0 {
            return 0;
        }
        if current_boot_epoch != self.checkpoint_boot_epoch {
            return self.remaining_ttl_ms;
        }
        let elapsed = current_mono_ms.saturating_sub(self.checkpoint_mono_ms);
        self.remaining_ttl_ms.saturating_sub(elapsed)
    }

    pub fn is_active(&self, current_boot_epoch: u64, current_mono_ms: u64) -> bool {
        self.remaining_at(current_boot_epoch, current_mono_ms) > 0
    }

    pub fn reanchor(&mut self, boot_epoch: u64, mono_ms: u64) {
        self.remaining_ttl_ms = self.remaining_at(boot_epoch, mono_ms);
        self.checkpoint_boot_epoch = boot_epoch;
        self.checkpoint_mono_ms = mono_ms;
    }
}

/// Pure monotonic TTL merge law for `RetentionPin` upserts (shared directly with Kani proofs):
/// NEVER truncates an active pin's remaining monotonic TTL.
pub const fn merge_retention_pin_ttl(existing_remaining_ms: u64, incoming_ttl_ms: u64) -> u64 {
    if existing_remaining_ms > 0 && existing_remaining_ms > incoming_ttl_ms {
        existing_remaining_ms
    } else {
        incoming_ttl_ms
    }
}

/// Runtime non-persistent lease protecting chunks and objects across `commit_blob_write -> admit_record`,
/// `create_object -> link_child_in_dir`, and active streaming reads.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct LeaseId(pub u64);

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ObjectLease {
    pub objects: BTreeSet<(AccessDomainId, ObjectId)>,
    pub chunks: BTreeSet<BlobChunkId>,
}

/// Phase-carrying conservative GC mark state.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum GcMarkState {
    #[default]
    Idle,
    Marking {
        worklist: Vec<(AccessDomainId, ObjectId)>,
        visited_objects: BTreeSet<(AccessDomainId, ObjectId)>,
        visited_chunks: BTreeSet<BlobChunkId>,
        visited_manifest_roots: BTreeMap<BlobChunkId, ManifestBranchRef>,
        start_generation: u64,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum GcStepOutcome {
    BudgetPaused {
        visited: usize,
    },
    ConservativeAbortPendingDeps,
    Complete {
        reclaimable: Vec<BlobChunkId>,
        verified_generation: u64,
    },
}

/// Persistent retention request (`ttl_ms` is non-zero by type).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetentionPinRequest {
    pub pin_id: RecordId,
    pub protected_chunks: BTreeSet<BlobChunkId>,
    pub ttl_ms: NonZeroU64,
}

/// Compact domain-scoped persistent retention request (zero per-chunk enumeration, purged in O(1)
/// by `forget_domain`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DomainRetentionPinRequest {
    pub pin_id: RecordId,
    pub domain: AccessDomainId,
    pub ttl_ms: NonZeroU64,
}

/// Receipt returned ONLY AFTER durable `commit_batch` + `flush_durable`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetentionPinReceipt {
    pub pin_id: RecordId,
    pub generation: u64,
    pub remaining_ttl_ms: u64,
}

/// Per-domain live physical blob storage breakdown (domain-agnostic substrate primitive).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainStorageAccounting {
    pub domain: AccessDomainId,
    pub parent_domain: Option<AccessDomainId>,
    pub app_tag: Option<String>,
    pub live_blob_bytes: u64,
    pub live_object_count: u64,
}

/// Metadata-only local node storage accounting derived from `ChunkQuotaLedger` and
/// conservative GC reachability roots (zero chunk payload reads).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeStorageAccounting {
    pub total_physical_blob_bytes: u64,
    pub quota_bytes: Option<u64>,
    pub available_disk_bytes: Option<u64>,
    pub live_blob_bytes: u64,
    pub history_blob_bytes: u64,
    pub protected_other_blob_bytes: u64,
    pub reclaimable_blob_bytes: u64,
    pub reclaimable_chunk_count: u64,
    pub truncated: bool,
    pub pending_deps_blocking_gc: bool,
    pub domains: Vec<DomainStorageAccounting>,
}

/// Outcome of an explicit conservative storage reclamation pass.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageReclaimReport {
    pub freed_bytes: u64,
    pub freed_chunks: u64,
    pub remaining_physical_bytes: u64,
    pub aborted_pending_deps: bool,
}

/// Hard bound on entries retained in the incremental GC write barrier before failing closed.
const MAX_GC_WRITE_BARRIER_ENTRIES: usize = 65_536;

/// Snapshot of the last completed incremental mark pass paired with its root generation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct CompletedGcMark {
    pub generation: u64,
    pub reclaimable: BTreeSet<BlobChunkId>,
    pub live_manifest_roots: Vec<ManifestBranchRef>,
}

/// Bounded write-barrier delta recorded while incremental marking is active or awaiting sweep.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct GcWriteBarrierState {
    pub active: bool,
    pub start_generation: u64,
    pub protected_chunks: BTreeSet<BlobChunkId>,
    pub manifest_roots: BTreeMap<BlobChunkId, ManifestBranchRef>,
    pub root_objects: BTreeSet<(AccessDomainId, ObjectId)>,
    pub overflowed: bool,
}

impl GcWriteBarrierState {
    fn reset_active(&mut self, generation: u64) {
        self.active = true;
        self.start_generation = generation;
        self.protected_chunks.clear();
        self.manifest_roots.clear();
        self.root_objects.clear();
        self.overflowed = false;
    }

    fn clear_inactive(&mut self) {
        self.active = false;
        self.protected_chunks.clear();
        self.manifest_roots.clear();
        self.root_objects.clear();
        self.overflowed = false;
    }

    fn total_entries(&self) -> usize {
        self.protected_chunks
            .len()
            .saturating_add(self.manifest_roots.len())
            .saturating_add(self.root_objects.len())
    }
}

/// Single-node in-memory GC root tracker owned by `LocalNode`.
#[derive(Clone, Debug, Default)]
pub(crate) struct LocalGcState {
    pub retention_pins: BTreeMap<RecordId, RetentionPin>,
    pub history_retained_chunks: BTreeSet<BlobChunkId>,
    pub object_leases: BTreeMap<LeaseId, ObjectLease>,
    pub next_lease_id: u64,
    pub retention_root_generation: u64,
    pub gc_state: GcMarkState,
    pub write_barrier: GcWriteBarrierState,
    pub last_completed_mark: Option<CompletedGcMark>,
}

impl LocalGcState {
    pub fn bump_generation(&mut self) -> u64 {
        self.retention_root_generation = self.retention_root_generation.saturating_add(1);
        self.retention_root_generation
    }

    pub fn invalidate_completed_mark(&mut self) {
        self.gc_state = GcMarkState::Idle;
        self.last_completed_mark = None;
        self.write_barrier.clear_inactive();
    }

    pub fn record_write_barrier_chunks(&mut self, chunks: impl IntoIterator<Item = BlobChunkId>) {
        if !self.write_barrier.active || self.write_barrier.overflowed {
            return;
        }
        for cid in chunks {
            if self.write_barrier.protected_chunks.contains(&cid) {
                continue;
            }
            if self.write_barrier.total_entries() >= MAX_GC_WRITE_BARRIER_ENTRIES {
                self.write_barrier.overflowed = true;
                return;
            }
            self.write_barrier.protected_chunks.insert(cid);
        }
    }

    pub fn record_write_barrier_manifest_roots(
        &mut self,
        roots: impl IntoIterator<Item = ManifestBranchRef>,
    ) {
        if !self.write_barrier.active || self.write_barrier.overflowed {
            return;
        }
        for root in roots {
            let cid = root.chunk_id();
            if self.write_barrier.manifest_roots.contains_key(&cid) {
                continue;
            }
            if self.write_barrier.total_entries() >= MAX_GC_WRITE_BARRIER_ENTRIES {
                self.write_barrier.overflowed = true;
                return;
            }
            self.write_barrier.manifest_roots.insert(cid, root);
        }
    }

    pub fn record_write_barrier_objects(
        &mut self,
        objects: impl IntoIterator<Item = (AccessDomainId, ObjectId)>,
    ) {
        if !self.write_barrier.active || self.write_barrier.overflowed {
            return;
        }
        for key in objects {
            if self.write_barrier.root_objects.contains(&key) {
                continue;
            }
            if self.write_barrier.total_entries() >= MAX_GC_WRITE_BARRIER_ENTRIES {
                self.write_barrier.overflowed = true;
                return;
            }
            self.write_barrier.root_objects.insert(key);
        }
    }

    pub fn clear_ephemeral_session_state(&mut self) {
        self.object_leases.clear();
        self.gc_state = GcMarkState::Idle;
        self.last_completed_mark = None;
        self.write_barrier.clear_inactive();
        let _ = self.bump_generation();
    }

    pub fn restore_retention_pin(&mut self, pin: RetentionPin) {
        self.retention_pins.insert(pin.pin_id, pin);
        let _ = self.bump_generation();
    }

    pub fn preview_upsert_retention_pin(
        &self,
        incoming: RetentionPin,
        boot_epoch: u64,
        now_mono_ms: u64,
    ) -> RetentionPin {
        if let Some(existing) = self.retention_pins.get(&incoming.pin_id) {
            let rem = existing.remaining_at(boot_epoch, now_mono_ms);
            let mut merged_chunks = incoming.protected_chunks;
            if rem > 0 {
                merged_chunks.extend(existing.protected_chunks.iter().copied());
            }
            let merged_ttl = merge_retention_pin_ttl(rem, incoming.remaining_ttl_ms);
            RetentionPin {
                pin_id: incoming.pin_id,
                domain: incoming.domain.or(existing.domain),
                protected_chunks: merged_chunks,
                remaining_ttl_ms: merged_ttl,
                checkpoint_boot_epoch: boot_epoch,
                checkpoint_mono_ms: now_mono_ms,
            }
        } else {
            RetentionPin {
                pin_id: incoming.pin_id,
                domain: incoming.domain,
                protected_chunks: incoming.protected_chunks,
                remaining_ttl_ms: incoming.remaining_ttl_ms,
                checkpoint_boot_epoch: boot_epoch,
                checkpoint_mono_ms: now_mono_ms,
            }
        }
    }

    pub fn upsert_retention_pin(
        &mut self,
        incoming: RetentionPin,
        boot_epoch: u64,
        now_mono_ms: u64,
    ) -> (RetentionPin, u64) {
        let merged = self.preview_upsert_retention_pin(incoming, boot_epoch, now_mono_ms);
        self.record_write_barrier_chunks(merged.protected_chunks.iter().copied());
        self.retention_pins.insert(merged.pin_id, merged.clone());
        let gen_id = self.bump_generation();
        (merged, gen_id)
    }

    pub fn release_retention_pin(&mut self, pin_id: RecordId) -> bool {
        let existed = self.retention_pins.remove(&pin_id).is_some();
        if existed {
            let _ = self.bump_generation();
        }
        existed
    }

    pub fn reanchor_all_retention_pins(
        &mut self,
        boot_epoch: u64,
        now_mono_ms: u64,
    ) -> Vec<RetentionPin> {
        let mut out = Vec::with_capacity(self.retention_pins.len());
        for pin in self.retention_pins.values_mut() {
            pin.reanchor(boot_epoch, now_mono_ms);
            out.push(pin.clone());
        }
        out
    }

    pub fn acquire_object_lease(&mut self, lease: ObjectLease) -> (LeaseId, u64) {
        self.record_write_barrier_chunks(lease.chunks.iter().copied());
        self.record_write_barrier_objects(lease.objects.iter().copied());
        self.next_lease_id = self.next_lease_id.saturating_add(1);
        let id = LeaseId(self.next_lease_id);
        self.object_leases.insert(id, lease);
        let gen_id = self.bump_generation();
        (id, gen_id)
    }

    pub fn extend_object_lease_chunks(
        &mut self,
        id: LeaseId,
        chunks: impl IntoIterator<Item = BlobChunkId>,
    ) -> bool {
        let collected: Vec<BlobChunkId> = chunks.into_iter().collect();
        let Some(lease) = self.object_leases.get_mut(&id) else {
            return false;
        };
        lease.chunks.extend(collected.iter().copied());
        self.record_write_barrier_chunks(collected);
        let _ = self.bump_generation();
        true
    }

    pub fn release_object_lease(&mut self, id: LeaseId) -> bool {
        let existed = self.object_leases.remove(&id).is_some();
        if existed {
            let _ = self.bump_generation();
        }
        existed
    }

    pub fn collect_non_object_protected_chunks(
        &self,
        boot_epoch: u64,
        mono_ms: u64,
    ) -> BTreeSet<BlobChunkId> {
        let mut protected = BTreeSet::new();
        for pin in self.retention_pins.values() {
            if pin.is_active(boot_epoch, mono_ms) {
                protected.extend(pin.protected_chunks.iter().copied());
            }
        }
        protected.extend(self.history_retained_chunks.iter().copied());
        for lease in self.object_leases.values() {
            protected.extend(lease.chunks.iter().copied());
        }
        protected
    }

    pub fn collect_active_pinned_domains(
        &self,
        boot_epoch: u64,
        mono_ms: u64,
    ) -> BTreeSet<AccessDomainId> {
        let mut domains = BTreeSet::new();
        for pin in self.retention_pins.values() {
            if pin.is_domain_scoped()
                && pin.is_active(boot_epoch, mono_ms)
                && let Some(dom) = pin.domain
            {
                domains.insert(dom);
            }
        }
        domains
    }
}

/// Maximum `BlobChunkId` entries permitted in a single persisted `RetentionPin` row.
/// Shared by encoder, decoder, and callers (`FinalizeSync` shards larger sets across pins).
pub const MAX_RETENTION_PIN_CHUNKS: usize = 16_384;

pub(crate) fn encode_pin_payload(pin: &RetentionPin) -> Vec<u8> {
    let mut enc = Encoder::default();
    enc.array(7);
    SchemaVersion.encode(&mut enc);
    pin.pin_id.encode(&mut enc);
    enc.option(pin.domain.as_ref());
    enc.unsigned(pin.remaining_ttl_ms);
    enc.unsigned(pin.checkpoint_boot_epoch);
    enc.unsigned(pin.checkpoint_mono_ms);
    enc.array(pin.protected_chunks.len() as u64);
    for id in &pin.protected_chunks {
        id.encode(&mut enc);
    }
    enc.into_bytes()
}

pub(crate) fn decode_pin_payload(bytes: &[u8]) -> Result<RetentionPin, NodeError> {
    let mut dec = Decoder::new(bytes);
    dec.array(7).map_err(KernelError::from)?;
    SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
    let pin_id = RecordId::decode(&mut dec).map_err(KernelError::from)?;
    let domain = dec.option().map_err(KernelError::from)?;
    let remaining_ttl_ms = dec.unsigned().map_err(KernelError::from)?;
    let checkpoint_boot_epoch = dec.unsigned().map_err(KernelError::from)?;
    let checkpoint_mono_ms = dec.unsigned().map_err(KernelError::from)?;
    let n = dec
        .bounded_array_len_max(MAX_RETENTION_PIN_CHUNKS)
        .map_err(KernelError::from)?;
    let mut protected_chunks = BTreeSet::new();
    let mut prev_cid: Option<BlobChunkId> = None;
    for _ in 0..n {
        let cid = BlobChunkId::decode(&mut dec).map_err(KernelError::from)?;
        if prev_cid.is_some_and(|prev| cid <= prev) {
            return Err(KernelError::Decode(replica_kernel::DecodeError::NonCanonical).into());
        }
        prev_cid = Some(cid);
        protected_chunks.insert(cid);
    }
    dec.finish().map_err(KernelError::from)?;
    Ok(RetentionPin {
        pin_id,
        domain,
        protected_chunks,
        remaining_ttl_ms,
        checkpoint_boot_epoch,
        checkpoint_mono_ms,
    })
}

type LocalWorkProtection = (BTreeSet<BlobChunkId>, Vec<ManifestBranchRef>);

impl LocalNode {
    // ==================== Domain-Agnostic RetentionPin Contract ====================

    pub async fn pin_retention(
        &self,
        req: RetentionPinRequest,
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<RetentionPinReceipt, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;

        let now_mono = self.env.monotonic_ms();
        let (boot_epoch, merged_pin) = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            guard.quota.check_current_quota()?;
            let incoming = RetentionPin {
                pin_id: req.pin_id,
                domain: None,
                protected_chunks: req.protected_chunks.clone(),
                remaining_ttl_ms: req.ttl_ms.get(),
                checkpoint_boot_epoch: guard.boot_epoch,
                checkpoint_mono_ms: now_mono,
            };
            let merged =
                guard
                    .gc
                    .preview_upsert_retention_pin(incoming, guard.boot_epoch, now_mono);
            if merged.protected_chunks.len() > MAX_RETENTION_PIN_CHUNKS {
                return Err(KernelError::QuotaExceeded.into());
            }
            (guard.boot_epoch, merged)
        };

        let chunk_list: Vec<BlobChunkId> = req.protected_chunks.iter().copied().collect();
        if !chunk_list.is_empty() {
            let present = self.store.has_blob_chunks(&chunk_list).await?;
            if !present.is_superset(&req.protected_chunks) {
                return Err(KernelError::MissingBlobChunk.into());
            }
        }
        let encoded = Bytes::from(encode_retention_pin(&merged_pin));

        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        kv_ops.push(KvWriteOp::Put {
            ns: NS_RETENTION_PINS,
            key: req.pin_id.as_bytes().to_vec(),
            value: encoded,
        });
        self.persist_batch_durable(kv_ops).await?;

        let mut guard = self.lock_inner()?;
        let (committed_pin, generation) = guard
            .gc
            .upsert_retention_pin(merged_pin, boot_epoch, now_mono);
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);

        Ok(RetentionPinReceipt {
            pin_id: req.pin_id,
            generation,
            remaining_ttl_ms: committed_pin.remaining_ttl_ms,
        })
    }

    /// Upserts a compact domain-scoped persistent retention pin (tagged with `req.domain`, zero
    /// per-chunk enumeration) so `FinalizeSync` protects domain chunks in O(1) storage and
    /// `forget_domain(req.domain)` purges the pin immediately.
    pub async fn pin_domain_retention(
        &self,
        req: DomainRetentionPinRequest,
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<RetentionPinReceipt, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;

        let now_mono = self.env.monotonic_ms();
        let (boot_epoch, merged_pin) = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            guard.quota.check_current_quota()?;
            let incoming = RetentionPin {
                pin_id: req.pin_id,
                domain: Some(req.domain),
                protected_chunks: BTreeSet::new(),
                remaining_ttl_ms: req.ttl_ms.get(),
                checkpoint_boot_epoch: guard.boot_epoch,
                checkpoint_mono_ms: now_mono,
            };
            let merged =
                guard
                    .gc
                    .preview_upsert_retention_pin(incoming, guard.boot_epoch, now_mono);
            (guard.boot_epoch, merged)
        };

        let encoded = Bytes::from(encode_retention_pin(&merged_pin));
        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        kv_ops.push(KvWriteOp::Put {
            ns: NS_RETENTION_PINS,
            key: req.pin_id.as_bytes().to_vec(),
            value: encoded,
        });
        self.persist_batch_durable(kv_ops).await?;

        let mut guard = self.lock_inner()?;
        let (committed_pin, generation) = guard
            .gc
            .upsert_retention_pin(merged_pin, boot_epoch, now_mono);
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);

        Ok(RetentionPinReceipt {
            pin_id: req.pin_id,
            generation,
            remaining_ttl_ms: committed_pin.remaining_ttl_ms,
        })
    }

    /// Atomically replaces a set of superseded `RetentionPin` shards with `new_pins` in one
    /// durable KV transaction, enforcing `MAX_RETENTION_PIN_CHUNKS` per shard so multi-GB syncs
    /// never persist an undecodable pin row.
    pub async fn replace_retention_pin_shards(
        &self,
        remove_pin_ids: &[RecordId],
        new_pins: Vec<RetentionPinRequest>,
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<Vec<RetentionPinReceipt>, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;

        for req in &new_pins {
            if req.protected_chunks.len() > MAX_RETENTION_PIN_CHUNKS {
                return Err(KernelError::QuotaExceeded.into());
            }
        }
        for req in &new_pins {
            let chunk_list: Vec<BlobChunkId> = req.protected_chunks.iter().copied().collect();
            if !chunk_list.is_empty() {
                let present = self.store.has_blob_chunks(&chunk_list).await?;
                if !present.is_superset(&req.protected_chunks) {
                    return Err(KernelError::MissingBlobChunk.into());
                }
            }
        }

        let now_mono = self.env.monotonic_ms();
        let new_pin_ids: BTreeSet<RecordId> = new_pins.iter().map(|r| r.pin_id).collect();
        let (boot_epoch, prepared_pins) = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            guard.quota.check_current_quota()?;
            let mut prepared = Vec::with_capacity(new_pins.len());
            for req in new_pins {
                let pin = RetentionPin {
                    pin_id: req.pin_id,
                    domain: None,
                    protected_chunks: req.protected_chunks,
                    remaining_ttl_ms: req.ttl_ms.get(),
                    checkpoint_boot_epoch: guard.boot_epoch,
                    checkpoint_mono_ms: now_mono,
                };
                prepared.push(pin);
            }
            (guard.boot_epoch, prepared)
        };

        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        for &old_id in remove_pin_ids {
            if !new_pin_ids.contains(&old_id) {
                kv_ops.push(KvWriteOp::Delete {
                    ns: NS_RETENTION_PINS,
                    key: old_id.as_bytes().to_vec(),
                });
            }
        }
        for pin in &prepared_pins {
            kv_ops.push(KvWriteOp::Put {
                ns: NS_RETENTION_PINS,
                key: pin.pin_id.as_bytes().to_vec(),
                value: Bytes::from(encode_retention_pin(pin)),
            });
        }
        if !kv_ops.is_empty() {
            self.persist_batch_durable(kv_ops).await?;
        }

        let mut guard = self.lock_inner()?;
        for &old_id in remove_pin_ids {
            let _ = guard.gc.release_retention_pin(old_id);
        }
        let mut receipts = Vec::with_capacity(prepared_pins.len());
        for pin in prepared_pins {
            let pin_id = pin.pin_id;
            let (committed_pin, generation) =
                guard.gc.upsert_retention_pin(pin, boot_epoch, now_mono);
            receipts.push(RetentionPinReceipt {
                pin_id,
                generation,
                remaining_ttl_ms: committed_pin.remaining_ttl_ms,
            });
        }
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(receipts)
    }

    pub async fn release_retention_pin(
        &self,
        pin_id: RecordId,
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;

        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        kv_ops.push(KvWriteOp::Delete {
            ns: NS_RETENTION_PINS,
            key: pin_id.as_bytes().to_vec(),
        });
        self.persist_batch_durable(kv_ops).await?;

        let mut guard = self.lock_inner()?;
        let _ = guard.gc.release_retention_pin(pin_id);
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        Ok(())
    }

    pub async fn release_expired_retention_pins(
        &self,
        pin_ids: &[RecordId],
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<usize, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let now_mono = self.env.monotonic_ms();
        let expired_ids: Vec<RecordId> = {
            let guard = self.lock_inner()?;
            let boot_epoch = guard.boot_epoch;
            pin_ids
                .iter()
                .copied()
                .filter(|pin_id| {
                    guard
                        .gc
                        .retention_pins
                        .get(pin_id)
                        .is_some_and(|p| !p.is_active(boot_epoch, now_mono))
                })
                .collect()
        };

        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        for &pin_id in &expired_ids {
            kv_ops.push(KvWriteOp::Delete {
                ns: NS_RETENTION_PINS,
                key: pin_id.as_bytes().to_vec(),
            });
        }
        if !kv_ops.is_empty() {
            self.persist_batch_durable(kv_ops).await?;
        }

        let mut guard = self.lock_inner()?;
        let mut released_count: usize = 0;
        for pin_id in expired_ids {
            if guard.gc.release_retention_pin(pin_id) {
                released_count = released_count.saturating_add(1);
            }
        }
        if released_count > 0 {
            guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        }
        Ok(released_count)
    }

    /// Atomically releases a batch of `RetentionPin`s alongside caller-supplied `FabricKvOp`s
    /// (used for bounded BlindDrop FIFO ring and global LRU eviction without leaking pins).
    pub async fn release_retention_pins_with_ops(
        &self,
        pin_ids: &[RecordId],
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<usize, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        for &pin_id in pin_ids {
            kv_ops.push(KvWriteOp::Delete {
                ns: NS_RETENTION_PINS,
                key: pin_id.as_bytes().to_vec(),
            });
        }
        if !kv_ops.is_empty() {
            self.persist_batch_durable(kv_ops).await?;
        }

        let mut guard = self.lock_inner()?;
        let mut released_count: usize = 0;
        for &pin_id in pin_ids {
            if guard.gc.release_retention_pin(pin_id) {
                released_count = released_count.saturating_add(1);
            }
        }
        if released_count > 0 {
            guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);
        }
        Ok(released_count)
    }

    pub async fn checkpoint_retention_pins(&self) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let now_mono = self.env.monotonic_ms();
        let (boot_epoch, kv_ops) = {
            let guard = self.lock_inner()?;
            let boot_epoch = guard.boot_epoch;
            let ops: Vec<KvWriteOp> = guard
                .gc
                .retention_pins
                .values()
                .map(|pin| {
                    let mut preview = pin.clone();
                    preview.reanchor(boot_epoch, now_mono);
                    KvWriteOp::Put {
                        ns: NS_RETENTION_PINS,
                        key: preview.pin_id.as_bytes().to_vec(),
                        value: Bytes::from(encode_retention_pin(&preview)),
                    }
                })
                .collect();
            (boot_epoch, ops)
        };
        if !kv_ops.is_empty() {
            self.persist_batch_durable(kv_ops).await?;
        }
        let mut guard = self.lock_inner()?;
        let _ = guard.gc.reanchor_all_retention_pins(boot_epoch, now_mono);
        Ok(())
    }

    pub async fn put_pinned_opaque_chunk(
        &self,
        bytes: Bytes,
        pin_id: RecordId,
        ttl_ms: NonZeroU64,
        fabric_ops: Vec<FabricKvOp>,
    ) -> Result<(BlobChunkId, RetentionPinReceipt), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let chunk_id = BlobChunkId::from_bytes(*derive_content_hash(&bytes).as_bytes());
        let added_physical = bytes.len() as u64;

        let now_mono = self.env.monotonic_ms();
        let is_new_chunk = self.store.has_blob_chunks(&[chunk_id]).await?.is_empty();
        let (boot_epoch, next_physical_bytes, next_disk_physical_bytes, merged_pin) = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            let (next_bytes, next_disk) = if is_new_chunk {
                guard.quota.check_additional_bytes(added_physical)?;
                let next = update_physical_bytes(
                    guard.quota.stats().physical_bytes,
                    None,
                    Some(added_physical),
                );
                let disk = guard.quota.preview_disk_physical_bytes(next);
                (next, disk)
            } else {
                guard.quota.check_current_quota()?;
                (
                    guard.quota.stats().physical_bytes,
                    guard.quota.disk_physical_bytes(),
                )
            };
            let mut protected_chunks = BTreeSet::new();
            protected_chunks.insert(chunk_id);
            let incoming = RetentionPin {
                pin_id,
                domain: None,
                protected_chunks,
                remaining_ttl_ms: ttl_ms.get(),
                checkpoint_boot_epoch: guard.boot_epoch,
                checkpoint_mono_ms: now_mono,
            };
            let merged =
                guard
                    .gc
                    .preview_upsert_retention_pin(incoming, guard.boot_epoch, now_mono);
            (guard.boot_epoch, next_bytes, next_disk, merged)
        };

        let encoded_pin = Bytes::from(encode_retention_pin(&merged_pin));
        let mut kv_ops: Vec<KvWriteOp> =
            fabric_ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        kv_ops.push(KvWriteOp::Put {
            ns: NS_RETENTION_PINS,
            key: pin_id.as_bytes().to_vec(),
            value: encoded_pin,
        });
        if is_new_chunk {
            kv_ops.push(KvWriteOp::Put {
                ns: NS_META,
                key: META_KEY_PHYSICAL_BLOB_BYTES.to_vec(),
                value: encode_u64_meta(next_disk_physical_bytes),
            });
            self.put_blob_chunk_guarded(chunk_id, bytes).await?;
        }
        self.persist_batch_durable(kv_ops).await?;

        let mut guard = self.lock_inner()?;
        let (committed_pin, generation) = guard
            .gc
            .upsert_retention_pin(merged_pin, boot_epoch, now_mono);
        if is_new_chunk {
            guard.quota.set_physical_bytes(next_physical_bytes);
        }
        guard.snapshot_rev = guard.snapshot_rev.saturating_add(1);

        Ok((
            chunk_id,
            RetentionPinReceipt {
                pin_id,
                generation,
                remaining_ttl_ms: committed_pin.remaining_ttl_ms,
            },
        ))
    }

    pub fn is_retention_pin_active(&self, pin_id: RecordId) -> Result<bool, NodeError> {
        let guard = self.lock_inner()?;
        let now_mono = self.env.monotonic_ms();
        Ok(guard
            .gc
            .retention_pins
            .get(&pin_id)
            .is_some_and(|p| p.is_active(guard.boot_epoch, now_mono)))
    }

    pub fn retention_pin_remaining_ms(&self, pin_id: RecordId) -> Result<u64, NodeError> {
        let guard = self.lock_inner()?;
        let now_mono = self.env.monotonic_ms();
        Ok(guard
            .gc
            .retention_pins
            .get(&pin_id)
            .map_or(0, |p| p.remaining_at(guard.boot_epoch, now_mono)))
    }

    pub fn acquire_object_lease(&self, lease: ObjectLease) -> Result<LeaseId, NodeError> {
        let mut guard = self.lock_inner()?;
        let (id, _) = guard.gc.acquire_object_lease(lease);
        Ok(id)
    }

    pub fn release_object_lease(&self, id: LeaseId) -> Result<(), NodeError> {
        let mut guard = self.lock_inner()?;
        let _ = guard.gc.release_object_lease(id);
        Ok(())
    }

    // ==================== Conservative Mark-Commit-Sweep GC ====================

    /// Expands live Merkle B-tree `ManifestBranchRef` roots fail-closed for conservative GC.
    /// Returns `Ok(None)` if ANY branch chunk is missing or fails cryptographic verification.
    pub(crate) async fn expand_manifest_roots_for_gc(
        &self,
        roots: &[ManifestBranchRef],
    ) -> Result<Option<BTreeSet<BlobChunkId>>, NodeError> {
        let mut protected = BTreeSet::new();
        let mut visited_branches = BTreeSet::new();
        let mut stack: Vec<ManifestBranchRef> = roots.to_vec();
        while let Some(branch_ref) = stack.pop() {
            protected.insert(branch_ref.chunk_id());
            if !visited_branches.insert(branch_ref.chunk_id()) {
                continue;
            }
            let Some(raw) = self.store.get_blob_chunk(branch_ref.chunk_id()).await? else {
                return Ok(None);
            };
            let Ok(obj) = CipherObjectV1::from_canonical_bytes(&raw) else {
                return Ok(None);
            };
            let Ok(node) = open_manifest_branch(branch_ref.domain_id(), &branch_ref, &obj) else {
                return Ok(None);
            };
            match node {
                ManifestBranchNodeV1::Leaf(chunks) => {
                    for desc in chunks {
                        protected.insert(desc.chunk_id());
                    }
                }
                ManifestBranchNodeV1::Internal(children) => {
                    for child in children {
                        protected.insert(child.chunk_id());
                        if !visited_branches.contains(&child.chunk_id()) {
                            stack.push(child);
                        }
                    }
                }
            }
        }
        Ok(Some(protected))
    }

    /// Collects initial root `(domain, object)` seeds across all domains and active leases.
    async fn collect_gc_root_objects(&self) -> Result<Vec<(AccessDomainId, ObjectId)>, NodeError> {
        let (explicit_roots, scan_all_domains, leased_objects) = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            let mut explicit = Vec::new();
            let mut scan_domains = Vec::new();
            for (&dom_id, dom) in &guard.domains {
                if dom.domain_roots().is_empty() {
                    scan_domains.push(dom_id);
                } else {
                    for &oid in dom.domain_roots() {
                        explicit.push((dom_id, oid));
                    }
                }
            }
            let mut leased = Vec::new();
            for lease in guard.gc.object_leases.values() {
                leased.extend(lease.objects.iter().copied());
            }
            (explicit, scan_domains, leased)
        };
        let mut seeds = explicit_roots;
        seeds.extend(leased_objects);
        for dom_id in scan_all_domains {
            let objs = self.list_domain_object_ids_from_store(dom_id).await?;
            for oid in objs {
                seeds.push((dom_id, oid));
            }
        }
        Ok(seeds)
    }

    /// Collects protected chunks & manifest roots referenced by `LocalWork` entries.
    /// Returns `Ok(None)` fail-closed if a local work entry cannot be decrypted (missing phase secret).
    fn collect_local_work_protection(&self) -> Result<Option<LocalWorkProtection>, NodeError> {
        let guard = self.lock_inner()?;
        let _ = guard.unlocked()?;
        let mut chunks = BTreeSet::new();
        let mut roots = Vec::new();
        for entry in &guard.local_works {
            let dom = entry.record.context.domain;
            let phase = entry.record.context.policy_phase;
            let Some(secret) = guard.resolve_phase_secret(dom, phase) else {
                return Ok(None);
            };
            let Ok(pt) = entry.record.open_plaintext(secret) else {
                return Ok(None);
            };
            for r in pt.retained_refs().iter() {
                if let RetentionRef::Blob(blob) = r {
                    for cid in blob.chunk_ids() {
                        chunks.insert(cid);
                    }
                    if let Some(root) = blob.tree_root() {
                        roots.push(root.clone());
                    }
                }
            }
        }
        Ok(Some((chunks, roots)))
    }

    /// Filters candidate reclaimable chunks against `pending_domains` fail-closed:
    /// chunks whose `CipherHeaderV1.domain_id` belongs to a domain with unresolved `pending_deps`
    /// (or whose header cannot be decoded) are NEVER reclaimed, while dead chunks belonging to
    /// healthy domains remain reclaimable.
    async fn filter_reclaimable_for_pending_domains(
        &self,
        candidates: Vec<BlobChunkId>,
        pending_domains: &BTreeSet<AccessDomainId>,
    ) -> Result<Vec<BlobChunkId>, NodeError> {
        if pending_domains.is_empty() || candidates.is_empty() {
            return Ok(candidates);
        }
        let mut safe = Vec::new();
        for cid in candidates {
            let Some(raw) = self.store.get_blob_chunk(cid).await? else {
                continue;
            };
            let Ok(dom_id) = CipherObjectV1::peek_domain_id(&raw) else {
                // Fail-closed: unframed or unrecognized chunk bytes stay protected while any
                // domain has unresolved pending dependencies.
                continue;
            };
            if !pending_domains.contains(&dom_id) {
                safe.push(cid);
            }
        }
        Ok(safe)
    }

    /// Filters candidate reclaimable chunks against active domain-scoped retention pins:
    /// chunks whose `CipherHeaderV1.domain_id` belongs to a pinned domain stay protected until the
    /// pin expires or the domain is forgotten.
    async fn filter_reclaimable_for_pinned_domains(
        &self,
        candidates: Vec<BlobChunkId>,
        pinned_domains: &BTreeSet<AccessDomainId>,
    ) -> Result<Vec<BlobChunkId>, NodeError> {
        if pinned_domains.is_empty() || candidates.is_empty() {
            return Ok(candidates);
        }
        let mut safe = Vec::new();
        for cid in candidates {
            let Some(raw) = self.store.get_blob_chunk(cid).await? else {
                continue;
            };
            if let Ok(dom_id) = CipherObjectV1::peek_domain_id(&raw)
                && pinned_domains.contains(&dom_id)
            {
                continue;
            }
            safe.push(cid);
        }
        Ok(safe)
    }

    /// Lock-free resumable Mark step over `NS_OBJECTS` (never requires all objects resident in RAM).
    pub async fn step_gc_mark_only(&self, step_budget: usize) -> Result<GcStepOutcome, NodeError> {
        self.check_commit_healthy()?;
        if !self.is_unlocked() {
            return Err(NodeError::Locked);
        }

        let budget = step_budget.max(1);
        let (current_gen, needs_init) = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            let cur_gen = guard.gc.retention_root_generation;
            let init = matches!(guard.gc.gc_state, GcMarkState::Idle);
            (cur_gen, init)
        };

        if needs_init {
            let seeds = self.collect_gc_root_objects().await?;
            let mut guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            let start_gen = guard.gc.retention_root_generation.max(current_gen);
            guard.gc.last_completed_mark = None;
            guard.gc.write_barrier.reset_active(start_gen);
            guard.gc.gc_state = GcMarkState::Marking {
                worklist: seeds,
                visited_objects: BTreeSet::new(),
                visited_chunks: BTreeSet::new(),
                visited_manifest_roots: BTreeMap::new(),
                start_generation: start_gen,
            };
        }

        let mut visited_this_step = 0usize;
        while visited_this_step < budget {
            let next_obj = {
                let mut guard = self.lock_inner()?;
                let _ = guard.unlocked()?;
                match &mut guard.gc.gc_state {
                    GcMarkState::Marking {
                        worklist,
                        visited_objects,
                        ..
                    } => {
                        let mut popped = None;
                        while let Some(cand) = worklist.pop() {
                            if visited_objects.insert(cand) {
                                popped = Some(cand);
                                break;
                            }
                        }
                        popped
                    }
                    GcMarkState::Idle => return Ok(GcStepOutcome::BudgetPaused { visited: 0 }),
                }
            };

            let Some((dom_id, obj_id)) = next_obj else {
                break;
            };
            visited_this_step = visited_this_step.saturating_add(1);

            if let Some((live_chunks, live_roots, live_objs)) =
                self.load_object_live_refs_for_gc(dom_id, obj_id).await?
            {
                let mut guard = self.lock_inner()?;
                if let GcMarkState::Marking {
                    worklist,
                    visited_objects,
                    visited_chunks,
                    visited_manifest_roots,
                    ..
                } = &mut guard.gc.gc_state
                {
                    visited_chunks.extend(live_chunks);
                    for r in live_roots {
                        visited_manifest_roots.entry(r.chunk_id()).or_insert(r);
                    }
                    for child_oid in live_objs {
                        let key = (dom_id, child_oid);
                        if !visited_objects.contains(&key) {
                            worklist.push(key);
                        }
                    }
                }
            }
        }

        // Check whether worklist is now exhausted.
        let completed_mark = {
            let mut guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            let done = match &guard.gc.gc_state {
                GcMarkState::Marking { worklist, .. } => worklist.is_empty(),
                GcMarkState::Idle => false,
            };
            if !done {
                return Ok(GcStepOutcome::BudgetPaused {
                    visited: visited_this_step,
                });
            }
            let prev = std::mem::replace(&mut guard.gc.gc_state, GcMarkState::Idle);
            let cur_gen = guard.gc.retention_root_generation;
            match prev {
                GcMarkState::Marking {
                    visited_chunks,
                    visited_manifest_roots,
                    ..
                } => (visited_chunks, visited_manifest_roots, cur_gen),
                GcMarkState::Idle => unreachable!(),
            }
        };

        let (mut protected, mut manifest_map, verified_generation) = completed_mark;
        let mono_ms = self.env.monotonic_ms();
        let (
            non_obj_protected,
            pinned_domains,
            pending_domains,
            barrier_overflowed,
            barrier_chunks,
            barrier_roots,
            barrier_objects,
        ) = {
            let guard = self.lock_inner()?;
            let non_obj = guard
                .gc
                .collect_non_object_protected_chunks(guard.boot_epoch, mono_ms);
            let pinned_doms = guard
                .gc
                .collect_active_pinned_domains(guard.boot_epoch, mono_ms);
            let pending_doms: BTreeSet<AccessDomainId> =
                guard.pending_deps.values().map(|d| d.domain).collect();
            (
                non_obj,
                pinned_doms,
                pending_doms,
                guard.gc.write_barrier.overflowed,
                guard.gc.write_barrier.protected_chunks.clone(),
                guard.gc.write_barrier.manifest_roots.clone(),
                guard.gc.write_barrier.root_objects.clone(),
            )
        };
        if barrier_overflowed {
            if let Ok(mut guard) = self.lock_inner() {
                guard.gc.invalidate_completed_mark();
            }
            return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
        }
        protected.extend(non_obj_protected);
        protected.extend(barrier_chunks);
        for (cid, root) in barrier_roots {
            manifest_map.entry(cid).or_insert(root);
        }

        // Traverse any bounded delta objects added concurrently via the write barrier during Mark.
        let mut delta_worklist: Vec<(AccessDomainId, ObjectId)> =
            barrier_objects.into_iter().collect();
        let mut delta_visited = BTreeSet::new();
        while let Some((dom_id, obj_id)) = delta_worklist.pop() {
            if !delta_visited.insert((dom_id, obj_id)) {
                continue;
            }
            if let Some((delta_chunks, live_roots, live_objs)) =
                self.load_object_live_refs_for_gc(dom_id, obj_id).await?
            {
                protected.extend(delta_chunks);
                for r in live_roots {
                    manifest_map.entry(r.chunk_id()).or_insert(r);
                }
                for child in live_objs {
                    if !delta_visited.contains(&(dom_id, child)) {
                        delta_worklist.push((dom_id, child));
                    }
                }
            }
        }

        let mut all_manifest_roots: Vec<ManifestBranchRef> = manifest_map.into_values().collect();
        let Some((lw_chunks, lw_roots)) = self.collect_local_work_protection()? else {
            return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
        };
        protected.extend(lw_chunks);
        all_manifest_roots.extend(lw_roots);

        if !all_manifest_roots.is_empty() {
            let Some(tree_protected) = self
                .expand_manifest_roots_for_gc(&all_manifest_roots)
                .await?
            else {
                return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
            };
            protected.extend(tree_protected);
        }

        let mut unreferenced = Vec::new();
        let mut blob_cursor = None;
        let blob_page_limit = NonZeroU32::MIN.saturating_add(1023);
        loop {
            let (entries, next) = self
                .store
                .list_blob_chunks_page(blob_cursor, blob_page_limit)
                .await?
                .into_parts();
            for (cid, _) in entries {
                if !protected.contains(&cid) {
                    unreferenced.push(cid);
                }
            }
            match next {
                Some(c) => blob_cursor = Some(c),
                None => break,
            }
        }
        let unpinned = self
            .filter_reclaimable_for_pinned_domains(unreferenced, &pinned_domains)
            .await?;
        let reclaimable = self
            .filter_reclaimable_for_pending_domains(unpinned, &pending_domains)
            .await?;
        if reclaimable.is_empty() && !pending_domains.is_empty() {
            return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
        }

        {
            let mut guard = self.lock_inner()?;
            guard.gc.last_completed_mark = Some(CompletedGcMark {
                generation: verified_generation,
                reclaimable: reclaimable.iter().copied().collect(),
                live_manifest_roots: all_manifest_roots,
            });
            // Keep write_barrier active until `finish_gc_sweep` completes so every concurrent
            // admission, lease, pin, or root update landing in the Mark -> Sweep window is caught.
            guard.gc.write_barrier.active = true;
        }

        Ok(GcStepOutcome::Complete {
            reclaimable,
            verified_generation,
        })
    }

    /// Executes the linearized Sweep phase inside `write_sweep_gate` in O(|candidates| + |delta|)
    /// time without full-node object/manifest re-traversal:
    /// validates `candidates` against non-object roots (active pins, domain-scoped pins, leases,
    /// history, local works), the bounded GC write-barrier delta, and direct `NS_BLOB_REFCOUNTS` /
    /// `NS_TREE_BLOB_OWNERS` / `NS_PENDING_MANIFEST_INDEX` lookups for any unmarked candidates.
    pub async fn finish_gc_sweep(
        &self,
        candidates: &[BlobChunkId],
    ) -> Result<GcStepOutcome, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;

        let (
            verified_gen,
            mut protected,
            mut pinned_domains,
            mut pending_domains,
            active_domains,
            barrier_overflowed,
            barrier_chunks,
            barrier_manifest_roots,
            marked_manifest_roots,
            mut worklist,
            marked_reclaimable,
        ) = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            let mono_ms = self.env.monotonic_ms();
            let base_protected = guard
                .gc
                .collect_non_object_protected_chunks(guard.boot_epoch, mono_ms);
            let pinned_doms = guard
                .gc
                .collect_active_pinned_domains(guard.boot_epoch, mono_ms);
            let pending_doms: BTreeSet<AccessDomainId> =
                guard.pending_deps.values().map(|d| d.domain).collect();
            let doms: Vec<AccessDomainId> = guard.domains.keys().copied().collect();
            let mut delta_objs: Vec<(AccessDomainId, ObjectId)> = guard
                .gc
                .write_barrier
                .root_objects
                .iter()
                .copied()
                .collect();
            for lease in guard.gc.object_leases.values() {
                delta_objs.extend(lease.objects.iter().copied());
            }
            let (marked, marked_roots) = guard
                .gc
                .last_completed_mark
                .as_ref()
                .map(|m| (m.reclaimable.clone(), m.live_manifest_roots.clone()))
                .unwrap_or_default();
            (
                guard.gc.retention_root_generation,
                base_protected,
                pinned_doms,
                pending_doms,
                doms,
                guard.gc.write_barrier.overflowed,
                guard.gc.write_barrier.protected_chunks.clone(),
                guard
                    .gc
                    .write_barrier
                    .manifest_roots
                    .values()
                    .cloned()
                    .collect::<Vec<_>>(),
                marked_roots,
                delta_objs,
                marked,
            )
        };

        if barrier_overflowed {
            if let Ok(mut guard) = self.lock_inner() {
                guard.gc.invalidate_completed_mark();
            }
            return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
        }

        protected.extend(barrier_chunks);

        let Some((lw_chunks, mut manifest_roots)) = self.collect_local_work_protection()? else {
            return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
        };
        protected.extend(lw_chunks);
        let mut seen_manifest_roots: BTreeSet<BlobChunkId> =
            manifest_roots.iter().map(|r| r.chunk_id()).collect();
        for r in marked_manifest_roots
            .into_iter()
            .chain(barrier_manifest_roots)
        {
            if seen_manifest_roots.insert(r.chunk_id()) {
                manifest_roots.push(r);
            }
        }

        // O(|delta|) traversal strictly over concurrently leased objects and write-barrier delta
        // root objects (zero full-node object scan!).
        let mut visited_objs = BTreeSet::new();
        while let Some((dom_id, obj_id)) = worklist.pop() {
            if !visited_objs.insert((dom_id, obj_id)) {
                continue;
            }
            if let Some((live_chunks, live_roots, live_objs)) =
                self.load_object_live_refs_for_gc(dom_id, obj_id).await?
            {
                protected.extend(live_chunks);
                for r in live_roots {
                    if seen_manifest_roots.insert(r.chunk_id()) {
                        manifest_roots.push(r);
                    }
                }
                for child in live_objs {
                    if !visited_objs.contains(&(dom_id, child)) {
                        worklist.push((dom_id, child));
                    }
                }
            }
        }

        if !manifest_roots.is_empty() {
            let Some(tree_protected) = self.expand_manifest_roots_for_gc(&manifest_roots).await?
            else {
                return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
            };
            protected.extend(tree_protected);
        }

        // O(|candidates|) direct verification against `NS_BLOB_REFCOUNTS`, `NS_TREE_BLOB_OWNERS`,
        // and `NS_PENDING_MANIFEST_INDEX` for any candidate not already proven unreachable by the
        // completed Mark pass (blocks adversarial direct `finish_gc_sweep` calls with live IDs).
        let mut seen_unmarked = BTreeSet::new();
        let unmarked_candidates: Vec<BlobChunkId> = candidates
            .iter()
            .copied()
            .filter(|cid| {
                !protected.contains(cid)
                    && !marked_reclaimable.contains(cid)
                    && seen_unmarked.insert(*cid)
            })
            .collect();
        if !unmarked_candidates.is_empty() && !active_domains.is_empty() {
            let one = NonZeroU32::MIN;
            for &dom_id in &active_domains {
                if !pending_domains.contains(&dom_id)
                    && !self
                        .store
                        .scan_range(
                            NS_PENDING_MANIFEST_INDEX,
                            KeyRange {
                                prefix: dom_id.as_bytes().to_vec(),
                            },
                            None,
                            one,
                        )
                        .await?
                        .entries()
                        .is_empty()
                {
                    pending_domains.insert(dom_id);
                }
            }
            let mut lookup_pairs: Vec<(AccessDomainId, BlobChunkId)> = Vec::new();
            for &cid in &unmarked_candidates {
                if active_domains.len() == 1 {
                    lookup_pairs.push((active_domains[0], cid));
                } else if let Some(raw) = self.store.get_blob_chunk(cid).await?
                    && let Ok(dom_id) = CipherObjectV1::peek_domain_id(&raw)
                {
                    lookup_pairs.push((dom_id, cid));
                } else {
                    for &dom_id in &active_domains {
                        lookup_pairs.push((dom_id, cid));
                    }
                }
            }
            if !lookup_pairs.is_empty() {
                let ref_keys: Vec<Vec<u8>> = lookup_pairs
                    .iter()
                    .map(|&(dom, cid)| blob_refcount_key(dom, cid))
                    .collect();
                let tree_keys: Vec<Vec<u8>> = lookup_pairs
                    .iter()
                    .map(|&(dom, cid)| tree_blob_owner_key(dom, cid))
                    .collect();
                let ref_vals = self.store.multi_get(NS_BLOB_REFCOUNTS, &ref_keys).await?;
                let tree_vals = self
                    .store
                    .multi_get(NS_TREE_BLOB_OWNERS, &tree_keys)
                    .await?;
                for (((_, cid), ref_opt), tree_opt) in
                    lookup_pairs.into_iter().zip(ref_vals).zip(tree_vals)
                {
                    if ref_opt.is_some() || tree_opt.is_some() {
                        protected.insert(cid);
                    }
                }
            }
        }

        // Re-verify generation and pending domains did not move during async reads (inside
        // write_sweep_gate, leases can still be acquired lock-free!).
        let extra_leased_objects: Vec<(AccessDomainId, ObjectId)> = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            pending_domains.extend(guard.pending_deps.values().map(|d| d.domain));
            if guard.gc.retention_root_generation != verified_gen {
                let mono_ms = self.env.monotonic_ms();
                protected.extend(
                    guard
                        .gc
                        .collect_non_object_protected_chunks(guard.boot_epoch, mono_ms),
                );
                pinned_domains.extend(
                    guard
                        .gc
                        .collect_active_pinned_domains(guard.boot_epoch, mono_ms),
                );
                protected.extend(guard.gc.write_barrier.protected_chunks.iter().copied());
                guard
                    .gc
                    .object_leases
                    .values()
                    .flat_map(|l| l.objects.iter().copied())
                    .filter(|key| !visited_objs.contains(key))
                    .collect()
            } else {
                Vec::new()
            }
        };
        if !extra_leased_objects.is_empty() {
            let mut extra_stack = extra_leased_objects;
            let mut extra_manifests = Vec::new();
            while let Some((dom_id, obj_id)) = extra_stack.pop() {
                if !visited_objs.insert((dom_id, obj_id)) {
                    continue;
                }
                if let Some((live_chunks, live_roots, live_objs)) =
                    self.load_object_live_refs_for_gc(dom_id, obj_id).await?
                {
                    protected.extend(live_chunks);
                    for r in live_roots {
                        if seen_manifest_roots.insert(r.chunk_id()) {
                            extra_manifests.push(r);
                        }
                    }
                    for child in live_objs {
                        if !visited_objs.contains(&(dom_id, child)) {
                            extra_stack.push((dom_id, child));
                        }
                    }
                }
            }
            if !extra_manifests.is_empty() {
                let Some(tree_protected) =
                    self.expand_manifest_roots_for_gc(&extra_manifests).await?
                else {
                    return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
                };
                protected.extend(tree_protected);
            }
        }

        let mut seen_cand = BTreeSet::new();
        let filtered_candidates: Vec<BlobChunkId> = candidates
            .iter()
            .copied()
            .filter(|cid| !protected.contains(cid) && seen_cand.insert(*cid))
            .collect();
        let unpinned_candidates = self
            .filter_reclaimable_for_pinned_domains(filtered_candidates, &pinned_domains)
            .await?;
        let final_reclaimable = self
            .filter_reclaimable_for_pending_domains(unpinned_candidates, &pending_domains)
            .await?;

        if final_reclaimable.is_empty() && !pending_domains.is_empty() {
            if let Ok(mut guard) = self.lock_inner() {
                guard.gc.invalidate_completed_mark();
            }
            return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
        }

        if !final_reclaimable.is_empty() {
            let deleting_sizes = self.store.blob_chunk_sizes(&final_reclaimable).await?;
            if let Err(err) = self.store.delete_blob_chunks(&final_reclaimable).await {
                return Err(
                    self.latch_indeterminate(format!("gc delete_blob_chunks failed: {err}"))
                );
            }
            let next_disk_physical_bytes = {
                let guard = self.lock_inner()?;
                let (_, next_disk) = guard.quota.preview_gc_deletion(&deleting_sizes);
                next_disk
            };
            self.persist_batch_durable(vec![KvWriteOp::Put {
                ns: NS_META,
                key: META_KEY_PHYSICAL_BLOB_BYTES.to_vec(),
                value: encode_u64_meta(next_disk_physical_bytes),
            }])
            .await?;

            let deleted_set: BTreeSet<BlobChunkId> = final_reclaimable.iter().copied().collect();
            let mut guard = self.lock_inner()?;
            if let NodeLifecycle::Unlocked(unlocked) = &mut guard.lifecycle {
                unlocked
                    .dedup_index
                    .retain(|_, desc| !deleted_set.contains(&desc.chunk_id()));
            }
            guard.quota.apply_gc_deletion(&deleting_sizes);
        }

        let final_gen = {
            let mut guard = self.lock_inner()?;
            guard.gc.invalidate_completed_mark();
            guard.gc.retention_root_generation
        };
        Ok(GcStepOutcome::Complete {
            reclaimable: final_reclaimable,
            verified_generation: final_gen,
        })
    }

    pub async fn step_conservative_gc(
        &self,
        step_budget: usize,
    ) -> Result<GcStepOutcome, NodeError> {
        let mark_out = self.step_gc_mark_only(step_budget).await?;
        match mark_out {
            GcStepOutcome::Complete { reclaimable, .. } => self.finish_gc_sweep(&reclaimable).await,
            other => Ok(other),
        }
    }

    /// Computes metadata-only physical blob accounting broken down by domain and protection class
    /// (live, history-retained, pinned/in-flight, and reclaimable) without reading blob payloads.
    pub async fn inspect_storage_accounting(
        &self,
        max_object_visits: usize,
    ) -> Result<NodeStorageAccounting, NodeError> {
        self.check_commit_healthy()?;
        let max_visits = max_object_visits.max(1);

        struct DomainMetaRow {
            domain: AccessDomainId,
            parent_domain: Option<AccessDomainId>,
            app_tag: Option<String>,
            explicit_roots: Vec<ObjectId>,
        }

        let (domain_metas, leased_objects, pending_domains) = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            let mut metas = Vec::with_capacity(guard.domains.len());
            for (&dom_id, dom) in &guard.domains {
                metas.push(DomainMetaRow {
                    domain: dom_id,
                    parent_domain: dom.genesis().parent_domain(),
                    app_tag: dom.app_tag().map(str::to_owned),
                    explicit_roots: dom.domain_roots().iter().copied().collect(),
                });
            }
            let mut leased = Vec::new();
            for lease in guard.gc.object_leases.values() {
                leased.extend(lease.objects.iter().copied());
            }
            let pending_doms: BTreeSet<AccessDomainId> =
                guard.pending_deps.values().map(|d| d.domain).collect();
            (metas, leased, pending_doms)
        };
        let pending_deps_blocking_gc = !pending_domains.is_empty();

        let mut worklist: Vec<(AccessDomainId, ObjectId, bool)> = Vec::new();
        for meta in &domain_metas {
            if meta.explicit_roots.is_empty() {
                let objs = self.list_domain_object_ids_from_store(meta.domain).await?;
                for oid in objs {
                    worklist.push((meta.domain, oid, true));
                }
            } else {
                for &oid in &meta.explicit_roots {
                    worklist.push((meta.domain, oid, true));
                }
            }
        }
        for (dom_id, oid) in leased_objects {
            worklist.push((dom_id, oid, false));
        }

        let mut visited_objects: BTreeSet<(AccessDomainId, ObjectId)> = BTreeSet::new();
        let mut all_live_chunks: BTreeSet<BlobChunkId> = BTreeSet::new();
        let mut domain_live_chunks: BTreeMap<AccessDomainId, BTreeSet<BlobChunkId>> =
            BTreeMap::new();
        let mut domain_object_counts: BTreeMap<AccessDomainId, u64> = BTreeMap::new();
        let mut domain_manifest_roots: BTreeMap<
            AccessDomainId,
            BTreeMap<BlobChunkId, ManifestBranchRef>,
        > = BTreeMap::new();
        let mut lease_only_chunks: BTreeSet<BlobChunkId> = BTreeSet::new();
        let mut lease_only_manifest_roots: BTreeMap<BlobChunkId, ManifestBranchRef> =
            BTreeMap::new();

        let mut visited_count = 0usize;
        let mut truncated = false;
        while let Some((dom_id, obj_id, belongs_to_domain_root)) = worklist.pop() {
            if !visited_objects.insert((dom_id, obj_id)) {
                continue;
            }
            if visited_count >= max_visits {
                truncated = true;
                break;
            }
            visited_count = visited_count.saturating_add(1);
            if let Some((live_chunks, live_roots, live_objs)) =
                self.load_object_live_refs_for_gc(dom_id, obj_id).await?
            {
                if belongs_to_domain_root {
                    let count = domain_object_counts.entry(dom_id).or_insert(0);
                    *count = count.saturating_add(1);
                    all_live_chunks.extend(live_chunks.iter().copied());
                    domain_live_chunks
                        .entry(dom_id)
                        .or_default()
                        .extend(live_chunks);
                    let root_map = domain_manifest_roots.entry(dom_id).or_default();
                    for r in live_roots {
                        root_map.entry(r.chunk_id()).or_insert(r);
                    }
                } else {
                    lease_only_chunks.extend(live_chunks);
                    for r in live_roots {
                        lease_only_manifest_roots.entry(r.chunk_id()).or_insert(r);
                    }
                }
                for child_oid in live_objs {
                    if !visited_objects.contains(&(dom_id, child_oid)) {
                        worklist.push((dom_id, child_oid, belongs_to_domain_root));
                    }
                }
            }
        }

        let mut manifest_incomplete = false;
        for (dom_id, root_map) in domain_manifest_roots {
            if root_map.is_empty() {
                continue;
            }
            let roots: Vec<ManifestBranchRef> = root_map.into_values().collect();
            match self.expand_manifest_roots_for_gc(&roots).await? {
                Some(tree_chunks) => {
                    all_live_chunks.extend(tree_chunks.iter().copied());
                    domain_live_chunks
                        .entry(dom_id)
                        .or_default()
                        .extend(tree_chunks);
                }
                None => {
                    manifest_incomplete = true;
                }
            }
        }
        if !lease_only_manifest_roots.is_empty() {
            let roots: Vec<ManifestBranchRef> = lease_only_manifest_roots.into_values().collect();
            match self.expand_manifest_roots_for_gc(&roots).await? {
                Some(tree_chunks) => {
                    lease_only_chunks.extend(tree_chunks);
                }
                None => {
                    manifest_incomplete = true;
                }
            }
        }

        let mut other_protected_chunks = lease_only_chunks;
        match self.collect_local_work_protection()? {
            Some((lw_chunks, lw_roots)) => {
                other_protected_chunks.extend(lw_chunks);
                if !lw_roots.is_empty() {
                    match self.expand_manifest_roots_for_gc(&lw_roots).await? {
                        Some(tree_chunks) => other_protected_chunks.extend(tree_chunks),
                        None => manifest_incomplete = true,
                    }
                }
            }
            None => {
                manifest_incomplete = true;
            }
        }

        let (quota_bytes, history_retained_chunks, pinned_domains) = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            let mono_ms = self.env.monotonic_ms();

            for pin in guard.gc.retention_pins.values() {
                if pin.is_active(guard.boot_epoch, mono_ms) {
                    other_protected_chunks.extend(pin.protected_chunks.iter().copied());
                }
            }
            for lease in guard.gc.object_leases.values() {
                other_protected_chunks.extend(lease.chunks.iter().copied());
            }
            (
                guard.quota.physical_quota_bytes(),
                guard.gc.history_retained_chunks.clone(),
                guard
                    .gc
                    .collect_active_pinned_domains(guard.boot_epoch, mono_ms),
            )
        };

        let mut total_physical_blob_bytes = 0u64;
        let mut live_blob_bytes = 0u64;
        let mut history_blob_bytes = 0u64;
        let mut protected_other_blob_bytes = 0u64;
        let mut domain_live_bytes: BTreeMap<AccessDomainId, u64> = BTreeMap::new();
        let mut unreferenced_candidates: Vec<(BlobChunkId, u64)> = Vec::new();
        let mut blob_cursor = None;
        let blob_page_limit = NonZeroU32::MIN.saturating_add(1023);
        loop {
            let (entries, next) = self
                .store
                .list_blob_chunks_page(blob_cursor, blob_page_limit)
                .await?
                .into_parts();
            for (cid, sz) in entries {
                total_physical_blob_bytes = total_physical_blob_bytes.saturating_add(sz);
                if all_live_chunks.contains(&cid) {
                    live_blob_bytes = live_blob_bytes.saturating_add(sz);
                    for (&dom_id, dom_chunks) in &domain_live_chunks {
                        if dom_chunks.contains(&cid) {
                            let entry = domain_live_bytes.entry(dom_id).or_insert(0);
                            *entry = entry.saturating_add(sz);
                        }
                    }
                } else if history_retained_chunks.contains(&cid) {
                    history_blob_bytes = history_blob_bytes.saturating_add(sz);
                } else if other_protected_chunks.contains(&cid) {
                    protected_other_blob_bytes = protected_other_blob_bytes.saturating_add(sz);
                } else if !pinned_domains.is_empty()
                    && let Some(raw) = self.store.get_blob_chunk(cid).await?
                    && let Ok(dom_id) = CipherObjectV1::peek_domain_id(&raw)
                    && pinned_domains.contains(&dom_id)
                {
                    protected_other_blob_bytes = protected_other_blob_bytes.saturating_add(sz);
                } else if !truncated && !manifest_incomplete {
                    unreferenced_candidates.push((cid, sz));
                }
            }
            match next {
                Some(c) => blob_cursor = Some(c),
                None => break,
            }
        }

        let domains: Vec<DomainStorageAccounting> = domain_metas
            .into_iter()
            .map(|meta| {
                let dom_bytes = domain_live_bytes.get(&meta.domain).copied().unwrap_or(0);
                let dom_objs = domain_object_counts.get(&meta.domain).copied().unwrap_or(0);
                DomainStorageAccounting {
                    domain: meta.domain,
                    parent_domain: meta.parent_domain,
                    app_tag: meta.app_tag,
                    live_blob_bytes: dom_bytes,
                    live_object_count: dom_objs,
                }
            })
            .collect();

        let (reclaimable_blob_bytes, reclaimable_chunk_count) = if pending_domains.is_empty() {
            let bytes = unreferenced_candidates
                .iter()
                .fold(0u64, |acc, (_, sz)| acc.saturating_add(*sz));
            (bytes, unreferenced_candidates.len() as u64)
        } else {
            let size_map: BTreeMap<BlobChunkId, u64> =
                unreferenced_candidates.iter().copied().collect();
            let cids: Vec<BlobChunkId> = unreferenced_candidates
                .into_iter()
                .map(|(c, _)| c)
                .collect();
            let safe = self
                .filter_reclaimable_for_pending_domains(cids, &pending_domains)
                .await?;
            let bytes = safe
                .iter()
                .filter_map(|cid| size_map.get(cid).copied())
                .fold(0u64, u64::saturating_add);
            (bytes, safe.len() as u64)
        };

        let available_disk_bytes = self.store.available_storage_bytes().await;
        Ok(NodeStorageAccounting {
            total_physical_blob_bytes,
            quota_bytes,
            available_disk_bytes,
            live_blob_bytes,
            history_blob_bytes,
            protected_other_blob_bytes,
            reclaimable_blob_bytes,
            reclaimable_chunk_count,
            truncated,
            pending_deps_blocking_gc,
            domains,
        })
    }

    /// Runs a bounded conservative GC mark-and-sweep cycle and reports exact freed bytes & chunks.
    pub async fn reclaim_storage(
        &self,
        step_budget_per_iter: usize,
        max_iters: usize,
    ) -> Result<StorageReclaimReport, NodeError> {
        let budget = step_budget_per_iter.max(1);
        let limit = max_iters.max(1);
        let mut mark_candidates: Option<Vec<BlobChunkId>> = None;
        for _ in 0..limit {
            match self.step_gc_mark_only(budget).await? {
                GcStepOutcome::BudgetPaused { .. } => continue,
                GcStepOutcome::ConservativeAbortPendingDeps => {
                    return Ok(StorageReclaimReport {
                        freed_bytes: 0,
                        freed_chunks: 0,
                        remaining_physical_bytes: self.storage_stats()?.physical_bytes,
                        aborted_pending_deps: true,
                    });
                }
                GcStepOutcome::Complete { reclaimable, .. } => {
                    mark_candidates = Some(reclaimable);
                    break;
                }
            }
        }
        let Some(candidates) = mark_candidates else {
            return Ok(StorageReclaimReport {
                freed_bytes: 0,
                freed_chunks: 0,
                remaining_physical_bytes: self.storage_stats()?.physical_bytes,
                aborted_pending_deps: false,
            });
        };
        if candidates.is_empty() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort WAL truncate & incremental vacuum during storage reclaim"
            )]
            let _ = self.store.checkpoint_storage().await;
            return Ok(StorageReclaimReport {
                freed_bytes: 0,
                freed_chunks: 0,
                remaining_physical_bytes: self.storage_stats()?.physical_bytes,
                aborted_pending_deps: false,
            });
        }
        let candidate_sizes = self.store.blob_chunk_sizes(&candidates).await?;
        let sweep_out = self.finish_gc_sweep(&candidates).await?;
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort WAL truncate & incremental vacuum during storage reclaim"
        )]
        let _ = self.store.checkpoint_storage().await;
        let remaining_physical_bytes = self.storage_stats()?.physical_bytes;
        match sweep_out {
            GcStepOutcome::ConservativeAbortPendingDeps => Ok(StorageReclaimReport {
                freed_bytes: 0,
                freed_chunks: 0,
                remaining_physical_bytes,
                aborted_pending_deps: true,
            }),
            GcStepOutcome::Complete { reclaimable, .. } => {
                let freed_bytes = reclaimable
                    .iter()
                    .filter_map(|cid| candidate_sizes.get(cid).copied())
                    .fold(0u64, u64::saturating_add);
                Ok(StorageReclaimReport {
                    freed_bytes,
                    freed_chunks: reclaimable.len() as u64,
                    remaining_physical_bytes,
                    aborted_pending_deps: false,
                })
            }
            GcStepOutcome::BudgetPaused { .. } => Ok(StorageReclaimReport {
                freed_bytes: 0,
                freed_chunks: 0,
                remaining_physical_bytes,
                aborted_pending_deps: false,
            }),
        }
    }
}

pub(crate) fn decode_retention_pin_checked(bytes: &[u8]) -> Result<RetentionPin, NodeError> {
    decode_retention_pin(bytes).map_err(|e| match e {
        NodeError::Kernel(k) => NodeError::Kernel(k),
        other => NodeError::Hal(HalError::Corrupt(format!("corrupt retention pin: {other}"))),
    })
}
