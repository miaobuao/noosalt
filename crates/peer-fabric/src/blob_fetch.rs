//! Content-addressed Blob chunk backfill, pipelined single-stream `BulkTransfer` fetching,
//! and unified domain-E2EE `PeerQuery` / `PeerOffer` sparse discovery for on-demand range reads.

use std::collections::{BTreeSet, VecDeque};

use bytes::Bytes;
use node_substrate::{
    AccessDomainId, BlobChunkId, BlobRef, BlobSyncMode, CanonicalSet, EndpointId, KernelError,
    NodeError, ObjectId, WireValue,
};

use crate::engine::{FETCH_CHUNKS_BATCH_SIZE, FabricError, FabricNode};
use crate::wire::{
    MAX_GOSSIP_PEER_QUERY_TARGETS, PeerLinkReq, PeerLinkResp, PeerQueryTargetV1, StorageClass,
    StreamOpenHeaderV1,
};

const ON_DEMAND_BLOB_FETCH_MAX_PEERS: usize = 16;
const PEER_QUERY_WAIT_MS: u64 = 150;
/// Number of concurrent `FetchChunks` requests kept in flight over the pipelined `BulkTransfer`
/// stream so high-BDP transfers saturate link bandwidth instead of stalling on stop-and-wait RTTs.
const FETCH_CHUNKS_PIPELINE_WINDOW: usize = 4;

fn peer_blob_priority(storage_class: Option<StorageClass>) -> u8 {
    match storage_class {
        Some(StorageClass::AlwaysOn) => 0,
        Some(StorageClass::Durable) => 1,
        None => 2,
        Some(StorageClass::Intermittent) => 3,
        Some(StorageClass::Ephemeral) => 4,
    }
}

impl FabricNode {
    /// Fetches missing blob chunks layer-by-layer (up to `MAX_MANIFEST_DEPTH + 1` rounds for
    /// `BlobSyncMode::FullClosure`, or a single round of inline chunks + tree roots for
    /// `BlobSyncMode::SmallInlineAndRootsOnly`).
    pub(crate) async fn fetch_blob_closure_from_peer_with_mode(
        &self,
        peer: EndpointId,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
        mode: BlobSyncMode,
    ) -> Result<(), FabricError> {
        let _ = self
            .fetch_blob_closure_from_peer_counted_with_mode(peer, domain, scope_objects, mode)
            .await?;
        Ok(())
    }

    pub(crate) async fn fetch_blob_closure_from_peer_counted_with_mode(
        &self,
        peer: EndpointId,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
        mode: BlobSyncMode,
    ) -> Result<usize, FabricError> {
        let mut total_fetched = 0usize;
        let max_rounds = match mode {
            BlobSyncMode::FullClosure => {
                usize::from(node_substrate::MAX_MANIFEST_DEPTH).saturating_add(1)
            }
            BlobSyncMode::SmallInlineAndRootsOnly => 1,
        };
        for _ in 0..max_rounds {
            let missing = self
                .node
                .missing_blob_chunks_for_domain_with_mode(domain, scope_objects, mode)
                .await?;
            if missing.is_empty() {
                break;
            }
            let ids: Vec<BlobChunkId> = missing.into_iter().collect();
            let fetched = self
                .fetch_chunks_from_peer_counted(peer, domain, ids)
                .await?;
            total_fetched = total_fetched.saturating_add(fetched);
            if fetched == 0 {
                break;
            }
        }
        Ok(total_fetched)
    }

    fn rank_blob_peers(&self, domain: AccessDomainId, missing: &[BlobChunkId]) -> Vec<EndpointId> {
        let mut hinted = BTreeSet::new();
        let mut ranked: Vec<(u8, EndpointId)> = Vec::new();
        if let Ok(st) = self.state.lock() {
            for &cid in missing {
                for ep in st
                    .sparse_peers
                    .get(domain, &PeerQueryTargetV1::BlobChunk(cid))
                {
                    if hinted.insert(ep) {
                        ranked.push((0, ep));
                    }
                }
            }
            for &ep in &st.known_peers {
                if hinted.contains(&ep) {
                    continue;
                }
                let cls = st.peer_caps.get(&ep).map(|(_, caps)| caps.storage_class);
                ranked.push((peer_blob_priority(cls).saturating_add(1), ep));
            }
        }
        ranked.sort_unstable();
        ranked
            .into_iter()
            .take(ON_DEMAND_BLOB_FETCH_MAX_PEERS)
            .map(|(_, ep)| ep)
            .collect()
    }

    /// Reads a logical byte range from `blob`, transparently pulling ONLY the missing encrypted
    /// `ManifestBranch` nodes and leaf `DataChunk`s intersecting `[offset, offset + len)` on demand
    /// from hinted sparse peers or connected peers (issuing unified `PeerQuery` discovery in the
    /// domain E2EE topic when initial peers lack the needed chunks).
    pub(crate) async fn read_blob_range_on_demand(
        &self,
        blob: &BlobRef,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, FabricError> {
        match self.node.read_blob_range(blob, offset, len).await {
            Ok(bytes) => return Ok(bytes),
            Err(NodeError::Kernel(KernelError::MissingBlobChunk)) => {}
            Err(other) => return Err(other.into()),
        }

        let domain = blob.domain();
        if self.is_domain_barrier_active(domain)? {
            return Err(NodeError::Kernel(KernelError::MissingBlobChunk).into());
        }

        let max_rounds = usize::from(node_substrate::MAX_MANIFEST_DEPTH)
            .saturating_add(2)
            .saturating_mul(2);
        let mut want_broadcasted = false;
        for _ in 0..max_rounds {
            let mut missing = self
                .node
                .missing_blob_range_chunks(blob, offset, len)
                .await?;
            if missing.is_empty() {
                break;
            }
            let peers = self.rank_blob_peers(domain, &missing);
            let mut round_fetched = 0usize;
            for &peer in &peers {
                if missing.is_empty() {
                    break;
                }
                let fetched = self
                    .fetch_chunks_from_peer_counted(peer, domain, missing.clone())
                    .await
                    .unwrap_or(0);
                round_fetched = round_fetched.saturating_add(fetched);
                if fetched > 0 {
                    let present = self.node.has_blob_chunks(&missing).await?;
                    missing.retain(|cid| !present.contains(cid));
                }
            }
            if round_fetched > 0 {
                want_broadcasted = false;
                continue;
            }
            if !missing.is_empty() && !want_broadcasted {
                want_broadcasted = true;
                let query_targets: Vec<PeerQueryTargetV1> = missing
                    .iter()
                    .copied()
                    .take(MAX_GOSSIP_PEER_QUERY_TARGETS)
                    .map(PeerQueryTargetV1::BlobChunk)
                    .collect();
                if !query_targets.is_empty() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort domain E2EE PeerQuery sparse discovery"
                    )]
                    let _ = self
                        .query_sparse_peers(domain, query_targets, PEER_QUERY_WAIT_MS)
                        .await;
                    let refreshed_peers = self.rank_blob_peers(domain, &missing);
                    if refreshed_peers.iter().any(|p| !peers.contains(p)) {
                        continue;
                    }
                }
            }
            if !missing.is_empty() && self.has_blind_drop_targets() {
                let blind_fetched = self
                    .fetch_missing_chunks_from_blind_custodians(domain, &missing)
                    .await
                    .unwrap_or(0);
                if blind_fetched > 0 {
                    want_broadcasted = false;
                    continue;
                }
            }
            break;
        }

        Ok(self.node.read_blob_range(blob, offset, len).await?)
    }

    pub async fn fetch_chunks_from_peer(
        &self,
        peer: EndpointId,
        domain: AccessDomainId,
        chunk_ids: Vec<BlobChunkId>,
    ) -> Result<(), FabricError> {
        let _ = self
            .fetch_chunks_from_peer_counted(peer, domain, chunk_ids)
            .await?;
        Ok(())
    }

    /// Pipelines windowed `FetchChunks` batches over ONE `StreamOpenHeaderV1::BulkTransfer` stream
    /// on the pooled authenticated `PeerSession` and persists received chunks in guarded batches.
    pub(crate) async fn fetch_chunks_from_peer_counted(
        &self,
        peer: EndpointId,
        domain: AccessDomainId,
        chunk_ids: Vec<BlobChunkId>,
    ) -> Result<usize, FabricError> {
        let mut remaining: VecDeque<BlobChunkId> = chunk_ids
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        if remaining.is_empty() {
            return Ok(0);
        }

        let (_verified, stream) = self
            .open_session_stream(peer, &StreamOpenHeaderV1::BulkTransfer)
            .await?;
        let mut total_received = 0usize;
        let mut in_flight: VecDeque<BTreeSet<BlobChunkId>> =
            VecDeque::with_capacity(FETCH_CHUNKS_PIPELINE_WINDOW);

        while !remaining.is_empty() || !in_flight.is_empty() {
            // Fill the pipelined request window ahead of draining responses.
            while in_flight.len() < FETCH_CHUNKS_PIPELINE_WINDOW && !remaining.is_empty() {
                let batch_len = remaining.len().min(FETCH_CHUNKS_BATCH_SIZE);
                let mut batch = Vec::with_capacity(batch_len);
                let mut expected = BTreeSet::new();
                for _ in 0..batch_len {
                    if let Some(cid) = remaining.pop_front() {
                        expected.insert(cid);
                        batch.push(cid);
                    }
                }
                let req = PeerLinkReq::FetchChunks {
                    domain,
                    chunk_ids: batch,
                };
                if let Err(e) = self
                    .send_frame_timed(stream.as_ref(), Bytes::from(req.to_canonical_bytes()))
                    .await
                {
                    stream.close().await;
                    return Err(e);
                }
                in_flight.push_back(expected);
            }

            let Some(expected) = in_flight.pop_front() else {
                break;
            };
            let resp_bytes = match self.recv_frame_timed(stream.as_ref()).await {
                Ok(Some(bytes)) => bytes,
                Ok(None) => {
                    stream.close().await;
                    return Err(FabricError::Transport("bulk transfer stream closed".into()));
                }
                Err(e) => {
                    stream.close().await;
                    return Err(e);
                }
            };
            let resp = match PeerLinkResp::from_canonical_bytes(&resp_bytes) {
                Ok(r) => r,
                Err(e) => {
                    stream.close().await;
                    return Err(KernelError::from(e).into());
                }
            };
            let PeerLinkResp::FetchChunks { chunks } = resp else {
                break;
            };

            let mut received: BTreeSet<BlobChunkId> = BTreeSet::new();
            let mut valid_batch: Vec<(BlobChunkId, Bytes)> = Vec::with_capacity(chunks.len());
            for (id, raw) in chunks {
                if !expected.contains(&id) || !received.insert(id) {
                    continue;
                }
                valid_batch.push((id, Bytes::from(raw)));
            }
            if !valid_batch.is_empty() {
                self.node.put_raw_blob_chunks_batch(valid_batch).await?;
                total_received = total_received.saturating_add(received.len());
            }
            if !received.is_empty() && received.len() < expected.len() {
                for id in expected {
                    if !received.contains(&id) {
                        remaining.push_back(id);
                    }
                }
            }
        }
        stream.close().await;
        Ok(total_received)
    }
}
