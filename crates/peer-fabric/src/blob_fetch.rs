//! Content-addressed Blob chunk backfill, pipelined single-stream `BulkTransfer` fetching,
//! and domain-E2EE `BlobWant` / `BlobHave` provider discovery for on-demand range reads.

use std::collections::BTreeSet;
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

use bytes::Bytes;
use node_substrate::{
    AccessDomainId, BlobChunkId, BlobRef, BlobSyncMode, CanonicalSet, EndpointId, KernelError,
    NodeError, ObjectId,
};

use crate::engine::{FETCH_CHUNKS_BATCH_SIZE, FabricError, FabricNode};
use crate::wire::{
    GossipFrameV1, MAX_GOSSIP_WANT_HAVE_CHUNKS, PeerLinkReq, PeerLinkResp, StorageClass,
    StreamOpenHeaderV1,
};

const ON_DEMAND_BLOB_FETCH_MAX_PEERS: usize = 16;
const BLOB_WANT_WAIT_MS: u64 = 150;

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
    pub(crate) async fn collect_blobs_for_domain(
        &self,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
    ) -> Result<(bool, BTreeSet<BlobChunkId>), FabricError> {
        let missing = self
            .node
            .missing_blob_chunks_for_domain(domain, scope_objects)
            .await?;
        let Some(closure) = self
            .node
            .domain_live_blob_closure_async(domain, scope_objects)
            .await?
        else {
            return Ok((false, BTreeSet::new()));
        };
        Ok((missing.is_empty(), closure))
    }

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
                for ep in st.chunk_providers.get(domain, cid) {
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
    /// from hinted `BlobHave` providers or connected peers (broadcasting `BlobWant` in the domain
    /// E2EE topic when initial peers lack the needed chunks).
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

        let max_rounds = usize::from(node_substrate::MAX_MANIFEST_DEPTH).saturating_add(2);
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
                let want_ids: Vec<BlobChunkId> = missing
                    .iter()
                    .copied()
                    .take(MAX_GOSSIP_WANT_HAVE_CHUNKS)
                    .collect();
                if !want_ids.is_empty() {
                    let notified = self.blob_have_notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort domain E2EE BlobWant provider discovery broadcast"
                    )]
                    let _ = self
                        .broadcast_gossip_frame(
                            domain,
                            &GossipFrameV1::BlobWant {
                                domain,
                                chunk_ids: want_ids,
                            },
                        )
                        .await;
                    #[cfg(not(target_arch = "wasm32"))]
                    {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "timeout expiry simply proceeds to retry newly discovered providers"
                        )]
                        let _ = tokio::time::timeout(
                            Duration::from_millis(BLOB_WANT_WAIT_MS),
                            notified,
                        )
                        .await;
                    }
                    #[cfg(target_arch = "wasm32")]
                    {
                        let env = self.node.env();
                        tokio::select! {
                            () = notified => {}
                            () = env.sleep_ms(BLOB_WANT_WAIT_MS) => {}
                        }
                    }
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

    /// Pipelines all `FetchChunks` batches over ONE `StreamOpenHeaderV1::BulkTransfer` stream on
    /// the pooled authenticated `PeerSession` (zero per-batch handshake or stream setup overhead).
    pub(crate) async fn fetch_chunks_from_peer_counted(
        &self,
        peer: EndpointId,
        domain: AccessDomainId,
        chunk_ids: Vec<BlobChunkId>,
    ) -> Result<usize, FabricError> {
        let mut remaining: Vec<BlobChunkId> = chunk_ids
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
        while !remaining.is_empty() {
            let batch_len = remaining.len().min(FETCH_CHUNKS_BATCH_SIZE);
            let batch: Vec<BlobChunkId> = remaining.drain(..batch_len).collect();
            let expected: BTreeSet<BlobChunkId> = batch.iter().copied().collect();
            let req = PeerLinkReq::FetchChunks {
                domain,
                chunk_ids: batch,
            };
            let resp = match self.stream_rpc(stream.as_ref(), &req).await {
                Ok(r) => r,
                Err(e) => {
                    stream.close().await;
                    return Err(e);
                }
            };
            let PeerLinkResp::FetchChunks { chunks } = resp else {
                break;
            };
            let mut received: BTreeSet<BlobChunkId> = BTreeSet::new();
            for (id, raw) in chunks {
                if !expected.contains(&id) {
                    continue;
                }
                self.node.put_raw_blob_chunk(id, Bytes::from(raw)).await?;
                received.insert(id);
                total_received = total_received.saturating_add(1);
            }
            if !received.is_empty() && received.len() < expected.len() {
                for id in expected {
                    if !received.contains(&id) {
                        remaining.push(id);
                    }
                }
            }
        }
        stream.close().await;
        Ok(total_received)
    }
}
