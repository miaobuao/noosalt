//! Content-addressed Blob chunk backfill and recursive Merkle B-tree closure fetching.

use std::collections::BTreeSet;

use bytes::Bytes;
use node_substrate::{AccessDomainId, BlobChunkId, CanonicalSet, EndpointId, ObjectId};

use crate::engine::{FETCH_CHUNKS_BATCH_SIZE, FabricError, FabricNode};
use crate::wire::{PeerLinkReq, PeerLinkResp};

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
            if fetched == 0 {
                break;
            }
        }
        Ok(())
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

    async fn fetch_chunks_from_peer_counted(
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
