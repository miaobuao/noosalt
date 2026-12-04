//! Durable `SyncObligation` persistence, local record commitment with atomic obligation
//! registration, shared AOI root computation, and background obligation reconciliation.

use std::collections::BTreeSet;
use std::num::NonZeroU8;

use bytes::Bytes;
use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, BoundedCanonicalSet, ContentHash, DecodeError,
    Decoder, DeviceRef, Encoder, EndpointId, FabricKvOp, KernelError, LeaseId,
    MAX_MERGEABLE_PARENTS, ObjectId, ObjectNonce, RecordBodyV1, RecordContextV1, RecordId,
    RecordPayloadV1, RecordPlaintextV1, RetentionRef, SchemaVersion, SignedRecordV1, WireValue,
    derive_content_hash, domain_separated_hash,
};

use crate::engine::{FabricBucket, FabricError, FabricNode};
use crate::facade::FabricEvent;
use crate::wire::{AckCoverageKind, GossipFrameV1, ObjectScope};

pub const MAX_SYNC_OBLIGATION_REPLICAS: usize = 64;
const PURPOSE_SCOPED_SYNC_ROOT: &[u8] = b"spacekernel/scoped-sync-root/v1";

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncObligationEntry {
    pub record_id: RecordId,
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub required_coverage: AckCoverageKind,
    pub required_replicas: NonZeroU8,
    pub acked_by: BTreeSet<DeviceRef>,
    pub logical_blob_bytes: u64,
}

impl SyncObligationEntry {
    pub const fn requires_blobs(&self) -> bool {
        matches!(
            self.required_coverage,
            AckCoverageKind::FullClosureWithBlobs
        )
    }

    pub fn is_satisfied(&self) -> bool {
        self.acked_by.len() >= usize::from(self.required_replicas.get())
    }
}

impl WireValue for SyncObligationEntry {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(8);
        SchemaVersion.encode(encoder);
        self.record_id.encode(encoder);
        self.domain.encode(encoder);
        self.object.encode(encoder);
        self.required_coverage.encode(encoder);
        encoder.unsigned(u64::from(self.required_replicas.get()));
        encoder.array(self.acked_by.len() as u64);
        for dev in &self.acked_by {
            dev.encode(encoder);
        }
        encoder.unsigned(self.logical_blob_bytes);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(8)?;
        SchemaVersion::decode(decoder)?;
        let record_id = RecordId::decode(decoder)?;
        let domain = AccessDomainId::decode(decoder)?;
        let object = ObjectId::decode(decoder)?;
        let required_coverage = AckCoverageKind::decode(decoder)?;
        let req_raw = decoder.unsigned()?;
        let req_u8 = u8::try_from(req_raw).map_err(|_| DecodeError::InvalidValue)?;
        if usize::from(req_u8) == 0 || usize::from(req_u8) > MAX_SYNC_OBLIGATION_REPLICAS {
            return Err(DecodeError::InvalidValue);
        }
        let required_replicas = NonZeroU8::new(req_u8).ok_or(DecodeError::InvalidValue)?;
        let ack_len = decoder.bounded_array_len_max(MAX_SYNC_OBLIGATION_REPLICAS)?;
        let mut acked_by = BTreeSet::new();
        let mut prev: Option<DeviceRef> = None;
        for _ in 0..ack_len {
            let dev = DeviceRef::decode(decoder)?;
            if let Some(p) = prev
                && dev <= p
            {
                return Err(DecodeError::NonCanonical);
            }
            prev = Some(dev);
            acked_by.insert(dev);
        }
        let logical_blob_bytes = decoder.unsigned()?;
        Ok(Self {
            record_id,
            domain,
            object,
            required_coverage,
            required_replicas,
            acked_by,
            logical_blob_bytes,
        })
    }
}

impl FabricNode {
    /// Configures the replica quorum $R$ (number of distinct non-ephemeral peer devices that must
    /// durably acknowledge each newly committed local record before its `SyncObligation` is cleared).
    pub fn set_required_sync_replicas(&self, replicas: NonZeroU8) {
        let clamped = NonZeroU8::new(
            replicas
                .get()
                .min(u8::try_from(MAX_SYNC_OBLIGATION_REPLICAS).unwrap_or(u8::MAX)),
        )
        .unwrap_or(NonZeroU8::MIN);
        if let Ok(mut st) = self.state.lock() {
            st.required_sync_replicas = clamped;
        }
    }

    pub fn required_sync_replicas(&self) -> NonZeroU8 {
        self.state
            .lock()
            .map(|st| st.required_sync_replicas)
            .unwrap_or(NonZeroU8::MIN)
    }

    pub fn pending_obligations(&self) -> Vec<SyncObligationEntry> {
        self.state
            .lock()
            .map(|st| {
                st.obligations
                    .values()
                    .filter(|o| !o.is_satisfied())
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Prunes any local `SyncObligation` entries whose record was retroactively evicted when a
    /// `HistorySeal` or preempting control arrived. Checks ONLY the pending obligation IDs via
    /// batched `multi_get` instead of scanning all records in the Space.
    pub(crate) async fn prune_evicted_obligations(
        &self,
        domain: AccessDomainId,
    ) -> Result<(), FabricError> {
        let pending_ids: Vec<RecordId> = self
            .state
            .lock()
            .map(|st| {
                st.obligations
                    .values()
                    .filter(|o| o.domain == domain)
                    .map(|o| o.record_id)
                    .collect()
            })
            .unwrap_or_default();
        if pending_ids.is_empty() {
            return Ok(());
        }
        let still_present = self
            .node
            .domain_has_records_batch_async(domain, &pending_ids)
            .await?;
        let evicted_ids: Vec<RecordId> = pending_ids
            .into_iter()
            .filter(|rid| !still_present.contains(rid))
            .collect();
        if evicted_ids.is_empty() {
            return Ok(());
        }
        let ops: Vec<FabricKvOp> = evicted_ids
            .iter()
            .map(|rid| FabricKvOp::Delete {
                bucket: FabricBucket::Obligations as u8,
                key: rid.as_bytes().to_vec(),
            })
            .collect();
        self.node.fabric_kv().commit(ops).await?;
        if let Ok(mut st) = self.state.lock() {
            for rid in evicted_ids {
                st.obligations.remove(&rid);
            }
        }
        Ok(())
    }

    /// Computes deterministic `scoped_sync_root` over all admitted records in `domain` whose
    /// object belongs to `scope` in O(1) (for `ObjectScope::All`) or O(|scope|) (for `Subset`)
    /// directly from the persisted incremental range-fingerprint index.
    pub(crate) async fn compute_scoped_root(
        &self,
        domain: AccessDomainId,
        scope: &ObjectScope,
    ) -> Result<(ContentHash, ContentHash), FabricError> {
        let mut scope_enc = Encoder::default();
        domain.encode(&mut scope_enc);
        scope.encode(&mut scope_enc);
        let scope_hash = derive_content_hash(&scope_enc.into_bytes());

        let acc = self
            .node
            .domain_scoped_reconcile_accumulator(domain, scope.as_subset())
            .await?;
        let limbs = acc.sum_limbs();
        let mut sum_bytes = [0u8; 32];
        for (idx, limb) in limbs.into_iter().enumerate() {
            sum_bytes[idx * 8..(idx + 1) * 8].copy_from_slice(&limb.to_le_bytes());
        }
        let sync_root = ContentHash::from_bytes(domain_separated_hash(
            PURPOSE_SCOPED_SYNC_ROOT,
            &[
                domain.as_bytes(),
                &acc.count().to_be_bytes(),
                &sum_bytes,
                acc.finalize().as_bytes(),
            ],
        ));
        Ok((scope_hash, sync_root))
    }

    pub(crate) fn invalidate_shared_cache_for_object(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
    ) {
        if let Ok(mut st) = self.state.lock() {
            st.converged_shared.retain(|(_, d), cache| {
                if *d != domain {
                    return true;
                }
                !cache.shared_objects.contains(&object)
            });
        }
    }

    /// Reconciles all pending durable `SyncObligation`s and persisted Drop gap-recovery domains
    /// across known peers.
    pub async fn reconcile_obligations(&self) -> Result<(), FabricError> {
        let (mut domains, peers): (BTreeSet<AccessDomainId>, Vec<EndpointId>) = {
            let st = self
                .state
                .lock()
                .map_err(|_| FabricError::Transport("fabric lock poisoned".into()))?;
            let domains = st
                .obligations
                .values()
                .filter(|o| !o.is_satisfied())
                .map(|o| o.domain)
                .collect();
            let peers = st.known_peers.iter().copied().collect();
            (domains, peers)
        };
        let gap_domains = self.pending_drop_gap_sync_domains();
        domains.extend(gap_domains.iter().copied());
        for domain in domains {
            let mut synced_any = false;
            for &peer in &peers {
                if self.sync_with_peer(peer, domain).await.is_ok() {
                    synced_any = true;
                }
            }
            if synced_any && gap_domains.contains(&domain) {
                self.clear_drop_gap_sync_domain(domain).await?;
            }
        }
        Ok(())
    }

    pub(crate) async fn commit_local_record(
        &self,
        domain: AccessDomainId,
        object: ObjectId,
        parents: BoundedCanonicalSet<RecordId, { MAX_MERGEABLE_PARENTS as usize }>,
        plaintext: RecordPlaintextV1,
    ) -> Result<RecordId, FabricError> {
        let phase_gate = self.domain_control_gate(domain)?;
        let phase_read = phase_gate.read().await;
        let dom = self
            .node
            .domain_state(domain)?
            .ok_or(KernelError::UnknownDomain)?;
        let phase = dom.head();
        let secret = self
            .node
            .domain_phase_secret(domain, phase)?
            .ok_or(KernelError::MissingPhaseSecret)?;
        let dev = self.node.local_device()?;

        let context = RecordContextV1 {
            domain,
            object,
            author: dev.device_ref(),
            policy_phase: phase,
            parents,
        };
        let mut nonce = [0u8; 24];
        self.node.env().fill_random(&mut nonce);
        let signed = SignedRecordV1::seal_and_sign(
            context,
            &plaintext,
            &secret,
            ObjectNonce::from_bytes(nonce),
            &dev,
        )?;
        let record_id = signed.record_id();

        let retained_refs = plaintext.retained_refs().clone();
        let required_coverage = if retained_refs
            .iter()
            .any(|r| matches!(r, RetentionRef::Blob(_)))
        {
            AckCoverageKind::FullClosureWithBlobs
        } else {
            AckCoverageKind::RecordsOnly
        };
        let logical_blob_bytes = {
            let payload = match plaintext.body() {
                RecordBodyV1::Genesis {
                    initial_payload, ..
                } => initial_payload.as_ref(),
                RecordBodyV1::Append { payload } => Some(payload),
            };
            match payload {
                Some(RecordPayloadV1::External(bref)) => bref.total_logical_length(),
                _ => retained_refs
                    .iter()
                    .filter_map(|r| match r {
                        RetentionRef::Blob(b) => Some(b.total_logical_length()),
                        RetentionRef::Object { .. } => None,
                    })
                    .fold(0u64, u64::saturating_add),
            }
        };
        let auto_max_mb = self.blind_client_routing_policy().auto_blind_file_max_mb;
        let auto_max_bytes = u64::from(auto_max_mb).saturating_mul(1024 * 1024);
        let mut auto_blobs = Vec::new();
        if auto_max_bytes > 0 {
            let mut seen_blob_keys = BTreeSet::new();
            for r in retained_refs.iter() {
                if let RetentionRef::Blob(b) = r
                    && b.total_logical_length() <= auto_max_bytes
                    && seen_blob_keys.insert(b.chunk_ids())
                {
                    auto_blobs.push(b.clone());
                }
            }
            let body_payload = match plaintext.body() {
                RecordBodyV1::Genesis {
                    initial_payload, ..
                } => initial_payload.as_ref(),
                RecordBodyV1::Append { payload } => Some(payload),
            };
            if let Some(RecordPayloadV1::External(b)) = body_payload
                && b.total_logical_length() <= auto_max_bytes
                && seen_blob_keys.insert(b.chunk_ids())
            {
                auto_blobs.push(b.clone());
            }
        }
        let obl = SyncObligationEntry {
            record_id,
            domain,
            object,
            required_coverage,
            required_replicas: self.required_sync_replicas(),
            acked_by: BTreeSet::new(),
            logical_blob_bytes,
        };
        let fabric_op = FabricKvOp::Put {
            bucket: FabricBucket::Obligations as u8,
            key: record_id.as_bytes().to_vec(),
            value: Bytes::from(obl.to_canonical_bytes()),
        };

        let already_known = self.node.has_record_async(domain, record_id).await?;
        let outcome = self
            .node
            .admit_record_with_fabric_ops(signed.clone(), AdmissionOrigin::Local, vec![fabric_op])
            .await?;
        drop(phase_read);

        if matches!(
            outcome,
            AcceptOutcome::Admitted { .. } | AcceptOutcome::RoutedToLocalWork(_)
        ) {
            let mut leases_to_release: Vec<LeaseId> = Vec::new();
            if let Ok(mut st) = self.state.lock() {
                for r in retained_refs.iter() {
                    match r {
                        RetentionRef::Blob(blob) => {
                            let cids = blob.chunk_ids();
                            if let Some(list) = st.pending_blob_leases.get_mut(&cids) {
                                if let Some(lid) = list.pop() {
                                    leases_to_release.push(lid);
                                }
                                if list.is_empty() {
                                    st.pending_blob_leases.remove(&cids);
                                }
                            }
                        }
                        RetentionRef::Object {
                            domain: d,
                            object: o,
                        } => {
                            if let Some(lid) = st.pending_object_leases.remove(&(*d, *o)) {
                                leases_to_release.push(lid);
                            }
                        }
                    }
                }
            }
            for lid in leases_to_release {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort release of temporary runtime ObjectLease after durable commit"
                )]
                let _ = self.node.release_object_lease(lid);
            }
        }

        match outcome {
            AcceptOutcome::Admitted {
                is_genesis_idempotent_replay,
                ..
            } => {
                if let Ok(mut st) = self.state.lock() {
                    st.obligations.insert(record_id, obl);
                }
                self.invalidate_shared_cache_for_object(domain, object);

                if !already_known && !is_genesis_idempotent_replay {
                    let drop_mode = if self.has_blind_drop_targets() {
                        crate::hot_cold::DropReconcileMode::AwaitOnChange
                    } else {
                        crate::hot_cold::DropReconcileMode::None
                    };
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort domain LRU promotion on local record admission"
                    )]
                    let _ = self
                        .record_domain_activity_and_reconcile(domain, drop_mode)
                        .await;
                }

                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "gossip broadcast is best-effort; durable SyncObligation guarantees convergence"
                )]
                let _ = self
                    .broadcast_gossip_frame(domain, &GossipFrameV1::RecordPushFull(signed.clone()))
                    .await;
                if self.has_blind_drop_targets()
                    && let Some(fabric) = self.weak_self().upgrade()
                {
                    drop(n0_future::task::spawn(async move {
                        fabric.replicate_record_to_blind_drop(domain, signed).await;
                        if !auto_blobs.is_empty() {
                            fabric
                                .auto_push_blobs_to_blind_custodians(domain, phase, auto_blobs)
                                .await;
                        }
                    }));
                }
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "watch channel may have no subscribers"
                )]
                let _ = self.events_tx.send(FabricEvent::RecordAccepted {
                    domain,
                    object,
                    record_id,
                });
                Ok(record_id)
            }
            AcceptOutcome::RoutedToLocalWork(entry) => {
                Err(FabricError::RoutedToLocalWork(entry.reason))
            }
            AcceptOutcome::DeterministicallyRejected(err) => Err(FabricError::Rejected(err)),
            AcceptOutcome::PendingDependency { .. } => {
                Err(FabricError::Rejected(KernelError::InvalidControlChain))
            }
        }
    }
}
