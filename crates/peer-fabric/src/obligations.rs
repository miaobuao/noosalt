//! Durable `SyncObligation` persistence, local record commitment with atomic obligation
//! registration, shared AOI root computation, and background obligation reconciliation.

use std::collections::BTreeSet;

use bytes::Bytes;
use node_substrate::{
    AcceptOutcome, AccessDomainId, AdmissionOrigin, BoundedCanonicalSet, ContentHash, Decoder,
    Encoder, EndpointId, FabricKvOp, KernelError, LeaseId, MAX_MERGEABLE_PARENTS, ObjectId,
    ObjectNonce, RecordContextV1, RecordId, RecordPlaintextV1, RetentionRef, SchemaVersion,
    SignedRecordV1, WireValue, derive_content_hash,
};

use crate::engine::{FabricBucket, FabricError, FabricNode};
use crate::facade::FabricEvent;
use crate::wire::{AckCoverageKind, GossipFrameV1, ObjectScope};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SyncObligationEntry {
    pub record_id: RecordId,
    pub domain: AccessDomainId,
    pub object: ObjectId,
    pub required_coverage: AckCoverageKind,
    pub satisfied: bool,
}

impl SyncObligationEntry {
    pub const fn requires_blobs(&self) -> bool {
        matches!(
            self.required_coverage,
            AckCoverageKind::FullClosureWithBlobs
        )
    }
}

impl WireValue for SyncObligationEntry {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        SchemaVersion.encode(encoder);
        self.record_id.encode(encoder);
        self.domain.encode(encoder);
        self.object.encode(encoder);
        self.required_coverage.encode(encoder);
        encoder.boolean(self.satisfied);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, node_substrate::DecodeError> {
        decoder.array(6)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            record_id: RecordId::decode(decoder)?,
            domain: AccessDomainId::decode(decoder)?,
            object: ObjectId::decode(decoder)?,
            required_coverage: AckCoverageKind::decode(decoder)?,
            satisfied: decoder.boolean()?,
        })
    }
}

impl FabricNode {
    pub fn pending_obligations(&self) -> Vec<SyncObligationEntry> {
        self.state
            .lock()
            .map(|st| {
                st.obligations
                    .values()
                    .filter(|o| !o.satisfied)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Prunes any local `SyncObligation` entries whose record was retroactively evicted when a
    /// `HistorySeal` or preempting control arrived.
    pub(crate) async fn prune_evicted_obligations(
        &self,
        domain: AccessDomainId,
    ) -> Result<(), FabricError> {
        let admitted: BTreeSet<RecordId> = self
            .node
            .domain_record_ids_in_scope_async(domain, None)
            .await?;
        let evicted_ids: Vec<RecordId> = self
            .state
            .lock()
            .map(|st| {
                st.obligations
                    .values()
                    .filter(|o| o.domain == domain && !admitted.contains(&o.record_id))
                    .map(|o| o.record_id)
                    .collect()
            })
            .unwrap_or_default();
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
    /// object belongs to `scope`.
    pub(crate) async fn compute_scoped_root(
        &self,
        domain: AccessDomainId,
        scope: &ObjectScope,
    ) -> Result<(ContentHash, ContentHash), FabricError> {
        let mut scope_enc = Encoder::default();
        domain.encode(&mut scope_enc);
        scope.encode(&mut scope_enc);
        let scope_hash = derive_content_hash(&scope_enc.into_bytes());

        let ids = self
            .node
            .domain_record_ids_in_scope_async(domain, scope.as_subset())
            .await?;
        let mut root_enc = Encoder::default();
        root_enc.array(ids.len() as u64);
        for id in ids {
            id.encode(&mut root_enc);
        }
        let sync_root = derive_content_hash(&root_enc.into_bytes());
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
                .filter(|o| !o.satisfied)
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
        let obl = SyncObligationEntry {
            record_id,
            domain,
            object,
            required_coverage,
            satisfied: false,
        };
        let fabric_op = FabricKvOp::Put {
            bucket: FabricBucket::Obligations as u8,
            key: record_id.as_bytes().to_vec(),
            value: Bytes::from(obl.to_canonical_bytes()),
        };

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
            AcceptOutcome::Admitted { .. } => {
                if let Ok(mut st) = self.state.lock() {
                    st.obligations.insert(record_id, obl);
                }
                self.invalidate_shared_cache_for_object(domain, object);

                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "gossip broadcast is best-effort; durable SyncObligation guarantees convergence"
                )]
                let _ = self
                    .broadcast_gossip_frame(domain, &GossipFrameV1::RecordPushFull(signed.clone()))
                    .await;
                if !self.blind_anchors_snapshot().is_empty()
                    && let Some(fabric) = self.weak_self().upgrade()
                {
                    drop(n0_future::task::spawn(async move {
                        fabric.replicate_record_to_blind_drop(domain, signed).await;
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
