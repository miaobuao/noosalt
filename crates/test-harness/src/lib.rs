#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]
//! Test-only fault-injection HAL wrappers and inspection helpers for LayeredKernel unit tests
//! and deterministic simulation testing (DST).
//!
//! Static architecture lint enforces that `test-harness` may ONLY appear in
//! `[dev-dependencies]` and never in any production crate's normal dependencies.

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use node_substrate::hal::{
    BlobChunkId, HalError, HalFuture, KeyHostSecurityTier, KeyPort, KeyRange, KvNamespace, KvPage,
    KvWriteOp, PageCursor, RawStorePort,
};
pub use node_substrate::mem_hal::{
    DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawNet, InMemoryRawStore,
};
use zeroize::Zeroizing;

/// Fault injection switches for [`FaultRawStore`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StoreFaultState {
    pub fail_writes: bool,
    pub fail_reads: bool,
    pub fail_blob_puts: bool,
}

/// Fault-injecting wrapper around any [`RawStorePort`] (e.g. [`InMemoryRawStore`]).
pub struct FaultRawStore<S = InMemoryRawStore> {
    inner: Arc<S>,
    faults: Mutex<StoreFaultState>,
}

impl<S> FaultRawStore<S> {
    pub fn new(inner: Arc<S>) -> Self {
        Self {
            inner,
            faults: Mutex::new(StoreFaultState::default()),
        }
    }

    pub fn inner(&self) -> &Arc<S> {
        &self.inner
    }

    pub fn set_faults(&self, state: StoreFaultState) {
        if let Ok(mut g) = self.faults.lock() {
            *g = state;
        }
    }

    fn snapshot_faults(&self) -> Result<StoreFaultState, HalError> {
        self.faults
            .lock()
            .map(|g| g.clone())
            .map_err(|_| HalError::Store("fault store lock poisoned".into()))
    }
}

impl<S: RawStorePort + 'static> RawStorePort for FaultRawStore<S> {
    fn commit_batch(&self, ops: Vec<KvWriteOp>) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            if self.snapshot_faults()?.fail_writes {
                return Err(HalError::Store("injected write fault".into()));
            }
            self.inner.commit_batch(ops).await
        })
    }

    fn flush_durable(&self) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            if self.snapshot_faults()?.fail_writes {
                return Err(HalError::Store("injected flush fault".into()));
            }
            self.inner.flush_durable().await
        })
    }

    fn get(&self, ns: KvNamespace, key: &[u8]) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        let key = key.to_vec();
        Box::pin(async move {
            if self.snapshot_faults()?.fail_reads {
                return Err(HalError::Store("injected read fault".into()));
            }
            self.inner.get(ns, &key).await
        })
    }

    fn multi_get(
        &self,
        ns: KvNamespace,
        keys: &[Vec<u8>],
    ) -> HalFuture<'_, Result<Vec<Option<Bytes>>, HalError>> {
        let keys = keys.to_vec();
        Box::pin(async move {
            if self.snapshot_faults()?.fail_reads {
                return Err(HalError::Store("injected multi_get fault".into()));
            }
            self.inner.multi_get(ns, &keys).await
        })
    }

    fn scan_range(
        &self,
        ns: KvNamespace,
        range: KeyRange,
        cursor: Option<PageCursor>,
        limit: NonZeroU32,
    ) -> HalFuture<'_, Result<KvPage, HalError>> {
        Box::pin(async move {
            if self.snapshot_faults()?.fail_reads {
                return Err(HalError::Store("injected scan fault".into()));
            }
            self.inner.scan_range(ns, range, cursor, limit).await
        })
    }

    fn put_blob_chunk(&self, id: BlobChunkId, bytes: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            if self.snapshot_faults()?.fail_blob_puts {
                return Err(HalError::Store("injected blob put fault".into()));
            }
            self.inner.put_blob_chunk(id, bytes).await
        })
    }

    fn get_blob_chunk(&self, id: BlobChunkId) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        Box::pin(async move {
            if self.snapshot_faults()?.fail_reads {
                return Err(HalError::Store("injected blob read fault".into()));
            }
            self.inner.get_blob_chunk(id).await
        })
    }

    fn has_blob_chunks(
        &self,
        ids: &[BlobChunkId],
    ) -> HalFuture<'_, Result<BTreeSet<BlobChunkId>, HalError>> {
        let ids = ids.to_vec();
        Box::pin(async move {
            if self.snapshot_faults()?.fail_reads {
                return Err(HalError::Store("injected blob check fault".into()));
            }
            self.inner.has_blob_chunks(&ids).await
        })
    }

    fn delete_blob_chunks(&self, ids: &[BlobChunkId]) -> HalFuture<'_, Result<(), HalError>> {
        let ids = ids.to_vec();
        Box::pin(async move {
            if self.snapshot_faults()?.fail_writes {
                return Err(HalError::Store("injected blob delete fault".into()));
            }
            self.inner.delete_blob_chunks(&ids).await
        })
    }

    fn list_blob_chunk_ids(&self) -> HalFuture<'_, Result<Vec<BlobChunkId>, HalError>> {
        Box::pin(async move {
            if self.snapshot_faults()?.fail_reads {
                return Err(HalError::Store("injected blob list fault".into()));
            }
            self.inner.list_blob_chunk_ids().await
        })
    }
}

/// Fault-injecting wrapper around [`KeyPort`].
pub struct FaultKeyPort<K = InMemoryKey> {
    inner: Arc<K>,
    unavailable: Mutex<bool>,
}

impl<K> FaultKeyPort<K> {
    pub fn new(inner: Arc<K>) -> Self {
        Self {
            inner,
            unavailable: Mutex::new(false),
        }
    }

    pub fn set_unavailable(&self, unavailable: bool) {
        if let Ok(mut g) = self.unavailable.lock() {
            *g = unavailable;
        }
    }
}

impl<K: KeyPort + 'static> KeyPort for FaultKeyPort<K> {
    fn security_tier(&self) -> KeyHostSecurityTier {
        self.inner.security_tier()
    }

    fn load_or_create_master_key(&self) -> HalFuture<'_, Result<Zeroizing<[u8; 32]>, HalError>> {
        Box::pin(async move {
            let blocked = self
                .unavailable
                .lock()
                .map(|g| *g)
                .map_err(|_| HalError::Key("fault key lock poisoned".into()))?;
            if blocked {
                return Err(HalError::Key("injected keyhost unavailable".into()));
            }
            self.inner.load_or_create_master_key().await
        })
    }

    fn wipe_master_key(&self) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move { self.inner.wipe_master_key().await })
    }
}

/// Scan raw storage bytes to verify that sensitive plaintext markers or key
/// material never leaked unencrypted onto disk/storage images.
pub fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Build default `peer-fabric` peer capabilities for tests.
pub fn default_test_peer_caps() -> peer_fabric::PeerCaps {
    peer_fabric::PeerCaps::default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contains_subslice_detects_exact_needle_and_rejects_empty() {
        assert!(!contains_subslice(b"abc", b""));
        assert!(contains_subslice(b"hello-secret-world", b"secret"));
        assert!(!contains_subslice(b"encrypted-ciphertext", b"secret"));
    }

    #[test]
    fn fault_store_and_key_wrappers_toggle_cleanly() {
        let store = FaultRawStore::new(Arc::new(InMemoryRawStore::new()));
        store.set_faults(StoreFaultState {
            fail_writes: true,
            ..Default::default()
        });
        assert!(store.snapshot_faults().expect("lock").fail_writes);

        let key = FaultKeyPort::new(Arc::new(InMemoryKey::from_seed([7u8; 32])));
        key.set_unavailable(true);
        assert_eq!(key.security_tier(), KeyHostSecurityTier::SoftwareMemory);
        assert_eq!(
            default_test_peer_caps().protocol_flags,
            peer_fabric::ProtocolFlags::V1
        );
    }
}
