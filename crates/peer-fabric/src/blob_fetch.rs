//! Content-addressed Blob chunk backfill and recursive Merkle B-tree closure fetching.

use std::collections::BTreeSet;

use bytes::Bytes;
use node_substrate::{
    AccessDomainId, BlobChunkId, BlobRef, BlobSyncMode, CanonicalSet, EndpointId, KernelError,
    NodeError, ObjectId,
};

use crate::engine::{FETCH_CHUNKS_BATCH_SIZE, FabricError, FabricNode};
use crate::wire::{PeerLinkReq, PeerLinkResp, StorageClass};

const ON_DEMAND_BLOB_FETCH_MAX_PEERS: usize = 16;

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
    /// `BlobSyncMode::InlineAndRootsOnly`).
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

    /// Reads a logical byte range from `blob`, transparently pulling ONLY the missing encrypted
    /// `ManifestBranch` nodes and leaf `DataChunk`s intersecting `[offset, offset + len)` on demand
    /// from connected peers (never downloading unrelated chunks of multi-GB Merkle B-tree blobs).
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
        let peers: Vec<EndpointId> = {
            let mut ranked: Vec<(u8, EndpointId)> = self
                .state
                .lock()
                .map(|st| {
                    st.known_peers
                        .iter()
                        .map(|&ep| {
                            let cls = st.peer_caps.get(&ep).map(|(_, caps)| caps.storage_class);
                            (peer_blob_priority(cls), ep)
                        })
                        .collect()
                })
                .unwrap_or_default();
            ranked.sort_unstable();
            ranked
                .into_iter()
                .take(ON_DEMAND_BLOB_FETCH_MAX_PEERS)
                .map(|(_, ep)| ep)
                .collect()
        };
        if peers.is_empty() {
            return Err(NodeError::Kernel(KernelError::MissingBlobChunk).into());
        }

        let max_rounds = usize::from(node_substrate::MAX_MANIFEST_DEPTH).saturating_add(2);
        for _ in 0..max_rounds {
            let mut missing = self
                .node
                .missing_blob_range_chunks(blob, offset, len)
                .await?;
            if missing.is_empty() {
                break;
            }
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
            if round_fetched == 0 {
                break;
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
