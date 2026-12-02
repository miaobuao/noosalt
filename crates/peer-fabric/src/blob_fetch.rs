//! Content-addressed Blob chunk backfill and recursive Merkle B-tree closure fetching.

use std::collections::BTreeSet;

use bytes::Bytes;
use node_substrate::{
    AccessDomainId, BlobChunkId, BlobRef, CanonicalSet, EndpointId, KernelError, NodeError,
    ObjectId,
};

use crate::engine::{FETCH_CHUNKS_BATCH_SIZE, FabricError, FabricNode};
use crate::wire::{PeerLinkReq, PeerLinkResp};

const ON_DEMAND_BLOB_FETCH_MAX_PEERS: usize = 8;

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

    /// Fetches missing blob chunks layer-by-layer (up to `MAX_MANIFEST_DEPTH + 1` rounds)
    /// so both encrypted `ManifestBranch` trees and leaf `DataChunk`s converge completely.
    pub(crate) async fn fetch_blob_closure_from_peer(
        &self,
        peer: EndpointId,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
    ) -> Result<(), FabricError> {
        let _ = self
            .fetch_blob_closure_from_peer_counted(peer, domain, scope_objects)
            .await?;
        Ok(())
    }

    pub(crate) async fn fetch_blob_closure_from_peer_counted(
        &self,
        peer: EndpointId,
        domain: AccessDomainId,
        scope_objects: Option<&CanonicalSet<ObjectId>>,
    ) -> Result<usize, FabricError> {
        let mut total_fetched = 0usize;
        let max_rounds = usize::from(node_substrate::MAX_MANIFEST_DEPTH).saturating_add(1);
        for _ in 0..max_rounds {
            let missing = self
                .node
                .missing_blob_chunks_for_domain(domain, scope_objects)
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

    /// Reads a logical byte range from `blob`, transparently pulling any missing encrypted chunks
    /// on-demand from connected peers if the record arrived ahead of background `FetchChunks`.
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
        let root_ids = blob.chunk_ids();
        if root_ids.is_empty() {
            return Err(NodeError::Kernel(KernelError::MissingBlobChunk).into());
        }
        let peers: Vec<EndpointId> = self
            .known_peers_snapshot()
            .into_iter()
            .take(ON_DEMAND_BLOB_FETCH_MAX_PEERS)
            .collect();
        if peers.is_empty() {
            return Err(NodeError::Kernel(KernelError::MissingBlobChunk).into());
        }

        for &peer in &peers {
            if let Ok(bytes) = self.node.read_blob_range(blob, offset, len).await {
                return Ok(bytes);
            }
            let present = self.node.has_blob_chunks(&root_ids).await?;
            let missing: Vec<BlobChunkId> = root_ids
                .iter()
                .copied()
                .filter(|cid| !present.contains(cid))
                .collect();
            if !missing.is_empty() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort on-demand chunk pull across peers; retries next peer on failure"
                )]
                let _ = self
                    .fetch_chunks_from_peer_counted(peer, domain, missing)
                    .await;
            }
            if blob.tree_root().is_some() {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort on-demand Merkle tree closure pull across peers"
                )]
                let _ = self
                    .fetch_blob_closure_from_peer_counted(peer, domain, None)
                    .await;
            }
            if let Ok(bytes) = self.node.read_blob_range(blob, offset, len).await {
                return Ok(bytes);
            }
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

    pub(crate) async fn fetch_chunks_from_peer_counted(
        &self,
        peer: EndpointId,
        domain: AccessDomainId,
        chunk_ids: Vec<BlobChunkId>,
    ) -> Result<usize, FabricError> {
        let mut total_received = 0usize;
        let mut remaining: Vec<BlobChunkId> = chunk_ids
            .into_iter()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        while !remaining.is_empty() {
            let batch_len = remaining.len().min(FETCH_CHUNKS_BATCH_SIZE);
            let batch: Vec<BlobChunkId> = remaining.drain(..batch_len).collect();
            let expected: BTreeSet<BlobChunkId> = batch.iter().copied().collect();
            let resp = self
                .send_peer_request(
                    peer,
                    PeerLinkReq::FetchChunks {
                        domain,
                        chunk_ids: batch,
                    },
                )
                .await?;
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
        Ok(total_received)
    }
}
