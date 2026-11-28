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
use std::num::NonZeroU64;

use bytes::Bytes;
use replica_kernel::{
    AccessDomainId, BlobChunkId, CipherObjectV1, Decoder, Encoder, KernelError,
    ManifestBranchNodeV1, ManifestBranchRef, ObjectId, RecordId, RetentionRef, SchemaVersion,
    WireValue, derive_content_hash, open_manifest_branch,
};

use crate::hal::{HalError, KvWriteOp};
use crate::lifecycle::{LocalNode, NodeError, NodeLifecycle};
use crate::local_kv::FabricKvOp;
use crate::store_schema::{NS_RETENTION_PINS, decode_retention_pin, encode_retention_pin};

/// Domain-agnostic persistent retention pin with Fail-Closed Monotonic Clock TTL.
/// Immune to wall-clock forward/backward jumps and never trusts wall-clock across crash/reboot.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RetentionPin {
    pub pin_id: RecordId,
    pub protected_chunks: BTreeSet<BlobChunkId>,
    pub remaining_ttl_ms: u64,
    pub checkpoint_boot_epoch: u64,
    pub checkpoint_mono_ms: u64,
}

impl RetentionPin {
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

/// Receipt returned ONLY AFTER durable `commit_batch` + `flush_durable`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetentionPinReceipt {
    pub pin_id: RecordId,
    pub generation: u64,
    pub remaining_ttl_ms: u64,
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
}

impl LocalGcState {
    pub fn bump_generation(&mut self) -> u64 {
        self.retention_root_generation = self.retention_root_generation.saturating_add(1);
        self.retention_root_generation
    }

    pub fn clear_ephemeral_session_state(&mut self) {
        self.object_leases.clear();
        self.gc_state = GcMarkState::Idle;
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
                protected_chunks: merged_chunks,
                remaining_ttl_ms: merged_ttl,
                checkpoint_boot_epoch: boot_epoch,
                checkpoint_mono_ms: now_mono_ms,
            }
        } else {
            RetentionPin {
                pin_id: incoming.pin_id,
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
        let Some(lease) = self.object_leases.get_mut(&id) else {
            return false;
        };
        lease.chunks.extend(chunks);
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
}

pub(crate) fn encode_pin_payload(pin: &RetentionPin) -> Vec<u8> {
    let mut enc = Encoder::default();
    enc.array(6);
    SchemaVersion.encode(&mut enc);
    pin.pin_id.encode(&mut enc);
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
    dec.array(6).map_err(KernelError::from)?;
    SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
    let pin_id = RecordId::decode(&mut dec).map_err(KernelError::from)?;
    let remaining_ttl_ms = dec.unsigned().map_err(KernelError::from)?;
    let checkpoint_boot_epoch = dec.unsigned().map_err(KernelError::from)?;
    let checkpoint_mono_ms = dec.unsigned().map_err(KernelError::from)?;
    let n = dec
        .bounded_array_len_max(16_384)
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

        let chunk_list: Vec<BlobChunkId> = req.protected_chunks.iter().copied().collect();
        if !chunk_list.is_empty() {
            let present = self.store.has_blob_chunks(&chunk_list).await?;
            if !present.is_superset(&req.protected_chunks) {
                return Err(KernelError::MissingBlobChunk.into());
            }
        }

        let now_mono = self.env.monotonic_ms();
        let (boot_epoch, merged_pin) = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            guard.quota.check_current_quota()?;
            let incoming = RetentionPin {
                pin_id: req.pin_id,
                protected_chunks: req.protected_chunks,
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
        let (boot_epoch, is_new_chunk, merged_pin) = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            let is_new = !guard.quota.contains(&chunk_id);
            if is_new {
                guard.quota.check_additional_bytes(added_physical)?;
            } else {
                guard.quota.check_current_quota()?;
            }
            let mut protected_chunks = BTreeSet::new();
            protected_chunks.insert(chunk_id);
            let incoming = RetentionPin {
                pin_id,
                protected_chunks,
                remaining_ttl_ms: ttl_ms.get(),
                checkpoint_boot_epoch: guard.boot_epoch,
                checkpoint_mono_ms: now_mono,
            };
            let merged =
                guard
                    .gc
                    .preview_upsert_retention_pin(incoming, guard.boot_epoch, now_mono);
            (guard.boot_epoch, is_new, merged)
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
            self.store.put_blob_chunk(chunk_id, bytes).await?;
        }
        self.persist_batch_durable(kv_ops).await?;

        let mut guard = self.lock_inner()?;
        let (committed_pin, generation) = guard
            .gc
            .upsert_retention_pin(merged_pin, boot_epoch, now_mono);
        if is_new_chunk {
            guard.quota.record_chunk(chunk_id, added_physical);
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
            let Some(secret) = guard.phase_secrets.get(&(dom, phase)) else {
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

    /// Lock-free resumable Mark step over `NS_OBJECTS` (never requires all objects resident in RAM).
    pub async fn step_gc_mark_only(&self, step_budget: usize) -> Result<GcStepOutcome, NodeError> {
        self.check_commit_healthy()?;
        if !self.is_unlocked() {
            return Err(NodeError::Locked);
        }

        let budget = step_budget.max(1);
        let (has_pending, current_gen, needs_init) = {
            let mut guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            if !guard.pending_deps.is_empty() {
                guard.gc.gc_state = GcMarkState::Idle;
                return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
            }
            let cur_gen = guard.gc.retention_root_generation;
            let init = match &guard.gc.gc_state {
                GcMarkState::Idle => true,
                GcMarkState::Marking {
                    start_generation, ..
                } => *start_generation != cur_gen,
            };
            (false, cur_gen, init)
        };
        let _ = has_pending;

        if needs_init {
            let seeds = self.collect_gc_root_objects().await?;
            let mut guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            if !guard.pending_deps.is_empty() {
                guard.gc.gc_state = GcMarkState::Idle;
                return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
            }
            guard.gc.gc_state = GcMarkState::Marking {
                worklist: seeds,
                visited_objects: BTreeSet::new(),
                visited_chunks: BTreeSet::new(),
                visited_manifest_roots: BTreeMap::new(),
                start_generation: current_gen,
            };
        }

        let mut visited_this_step = 0usize;
        while visited_this_step < budget {
            let next_obj = {
                let mut guard = self.lock_inner()?;
                let _ = guard.unlocked()?;
                if !guard.pending_deps.is_empty() {
                    guard.gc.gc_state = GcMarkState::Idle;
                    return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
                }
                let cur_gen = guard.gc.retention_root_generation;
                match &mut guard.gc.gc_state {
                    GcMarkState::Marking {
                        worklist,
                        visited_objects,
                        start_generation,
                        ..
                    } => {
                        if *start_generation != cur_gen {
                            guard.gc.gc_state = GcMarkState::Idle;
                            return Ok(GcStepOutcome::BudgetPaused {
                                visited: visited_this_step,
                            });
                        }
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

            if let Some(head) = self.load_object_head_cached(dom_id, obj_id).await? {
                let live_chunks = head.live_blob_chunks();
                let live_roots = head.live_manifest_roots();
                let live_objs = head.live_same_domain_objects();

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
            if !guard.pending_deps.is_empty() {
                guard.gc.gc_state = GcMarkState::Idle;
                return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
            }
            let cur_gen = guard.gc.retention_root_generation;
            let done = match &guard.gc.gc_state {
                GcMarkState::Marking {
                    worklist,
                    start_generation,
                    ..
                } => worklist.is_empty() && *start_generation == cur_gen,
                GcMarkState::Idle => false,
            };
            if !done {
                return Ok(GcStepOutcome::BudgetPaused {
                    visited: visited_this_step,
                });
            }
            let prev = std::mem::replace(&mut guard.gc.gc_state, GcMarkState::Idle);
            match prev {
                GcMarkState::Marking {
                    visited_chunks,
                    visited_manifest_roots,
                    start_generation,
                    ..
                } => (visited_chunks, visited_manifest_roots, start_generation),
                GcMarkState::Idle => unreachable!(),
            }
        };

        let (mut protected, manifest_map, verified_generation) = completed_mark;
        let mono_ms = self.env.monotonic_ms();
        let non_obj_protected = {
            let guard = self.lock_inner()?;
            guard
                .gc
                .collect_non_object_protected_chunks(guard.boot_epoch, mono_ms)
        };
        protected.extend(non_obj_protected);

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

        let stored = self.store.list_blob_chunk_ids().await?;
        let reclaimable: Vec<BlobChunkId> = stored
            .into_iter()
            .filter(|cid| !protected.contains(cid))
            .collect();

        Ok(GcStepOutcome::Complete {
            reclaimable,
            verified_generation,
        })
    }

    /// Executes the linearized Sweep phase inside `write_sweep_gate`:
    /// re-verifies ALL 5 retention roots against current authoritative state (catching any writes,
    /// leases, or pins that landed after Mark finished), deletes only genuinely unprotected chunks,
    /// flushes durable, and prunes deleted chunk IDs from `dedup_index` & `quota`.
    pub async fn finish_gc_sweep(
        &self,
        candidates: &[BlobChunkId],
    ) -> Result<GcStepOutcome, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;

        let (verified_gen, mut protected) = {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            if !guard.pending_deps.is_empty() {
                return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
            }
            let mono_ms = self.env.monotonic_ms();
            let base_protected = guard
                .gc
                .collect_non_object_protected_chunks(guard.boot_epoch, mono_ms);
            (guard.gc.retention_root_generation, base_protected)
        };

        let Some((lw_chunks, mut manifest_roots)) = self.collect_local_work_protection()? else {
            return Ok(GcStepOutcome::ConservativeAbortPendingDeps);
        };
        protected.extend(lw_chunks);

        // Full reachability re-verification from current roots inside `write_sweep_gate`.
        let mut worklist = self.collect_gc_root_objects().await?;
        let mut visited_objs = BTreeSet::new();
        let mut seen_manifest_roots = BTreeSet::new();
        for r in &manifest_roots {
            seen_manifest_roots.insert(r.chunk_id());
        }
        while let Some((dom_id, obj_id)) = worklist.pop() {
            if !visited_objs.insert((dom_id, obj_id)) {
                continue;
            }
            if let Some(head) = self.load_object_head_cached(dom_id, obj_id).await? {
                protected.extend(head.live_blob_chunks());
                for r in head.live_manifest_roots() {
                    if seen_manifest_roots.insert(r.chunk_id()) {
                        manifest_roots.push(r);
                    }
                }
                for child in head.live_same_domain_objects() {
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

        // Re-verify generation did not move during async reads (inside write_sweep_gate, leases
        // can still be acquired lock-free!).
        {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
            if guard.gc.retention_root_generation != verified_gen {
                // Re-collect lock-free leases/pins that could have been added concurrently.
                let mono_ms = self.env.monotonic_ms();
                protected.extend(
                    guard
                        .gc
                        .collect_non_object_protected_chunks(guard.boot_epoch, mono_ms),
                );
            }
        }

        let mut seen_cand = BTreeSet::new();
        let final_reclaimable: Vec<BlobChunkId> = candidates
            .iter()
            .copied()
            .filter(|cid| !protected.contains(cid) && seen_cand.insert(*cid))
            .collect();

        if !final_reclaimable.is_empty() {
            if let Err(err) = self.store.delete_blob_chunks(&final_reclaimable).await {
                return Err(
                    self.latch_indeterminate(format!("gc delete_blob_chunks failed: {err}"))
                );
            }
            self.flush_durable_guarded().await?;

            let deleted_set: BTreeSet<BlobChunkId> = final_reclaimable.iter().copied().collect();
            let mut guard = self.lock_inner()?;
            if let NodeLifecycle::Unlocked(unlocked) = &mut guard.lifecycle {
                unlocked
                    .dedup_index
                    .retain(|_, desc| !deleted_set.contains(&desc.chunk_id()));
            }
            for cid in &deleted_set {
                guard.quota.remove_chunk(cid);
            }
        }

        let final_gen = self.lock_inner()?.gc.retention_root_generation;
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
}

pub(crate) fn decode_retention_pin_checked(bytes: &[u8]) -> Result<RetentionPin, NodeError> {
    decode_retention_pin(bytes).map_err(|e| match e {
        NodeError::Kernel(k) => NodeError::Kernel(k),
        other => NodeError::Hal(HalError::Corrupt(format!("corrupt retention pin: {other}"))),
    })
}
