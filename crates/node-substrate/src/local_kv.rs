//! Scoped Fabric KV handle (`FabricKv` restricted to `KvNamespace::Fabric`) and
//! node-master-key AEAD-sealed local KV (`NS_SEALED_LOCAL_KV`).

use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use replica_kernel::{
    AeadBox, Decoder, Encoder, KernelError, ObjectNonce, SchemaVersion, SymmetricKey, WireValue,
    aead_decrypt, aead_encrypt,
};

use tokio::sync::Mutex as AsyncMutex;

use crate::hal::{KeyRange, KvNamespace, KvPage, KvWriteOp, PageCursor, RawStorePort};
use crate::lifecycle::{LocalNode, NodeError};
use crate::store_schema::{NS_SEALED_LOCAL_KV, local_kv_aad};

/// Restricted write operation scoped exclusively to `KvNamespace::Fabric(ns)`.
/// Prevents higher layers from ever mutating `KvNamespace::Kernel`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum FabricKvOp {
    Put {
        bucket: u8,
        key: Vec<u8>,
        value: Bytes,
    },
    Delete {
        bucket: u8,
        key: Vec<u8>,
    },
}

impl FabricKvOp {
    pub(crate) fn into_kv_op(self) -> KvWriteOp {
        match self {
            Self::Put { bucket, key, value } => KvWriteOp::Put {
                ns: KvNamespace::Fabric(bucket),
                key,
                value,
            },
            Self::Delete { bucket, key } => KvWriteOp::Delete {
                ns: KvNamespace::Fabric(bucket),
                key,
            },
        }
    }
}

/// Scoped KV handle restricting reads and writes to `KvNamespace::Fabric`.
/// Shares `LocalNode`'s `commit_latch` and `write_sweep_gate` so Fabric KV commits are linearized
/// against `recover_from_store()`, `lock()`, and `forget_domain()`, and blocked when indeterminate.
#[derive(Clone)]
pub struct FabricKv {
    pub(crate) store: Arc<dyn RawStorePort>,
    pub(crate) commit_latch: Arc<Mutex<Option<String>>>,
    pub(crate) write_sweep_gate: Arc<AsyncMutex<()>>,
}

impl FabricKv {
    pub async fn get(&self, bucket: u8, key: &[u8]) -> Result<Option<Bytes>, NodeError> {
        Ok(self.store.get(KvNamespace::Fabric(bucket), key).await?)
    }

    pub async fn commit(&self, ops: Vec<FabricKvOp>) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        {
            let guard = self.commit_latch.lock().map_err(|_| {
                NodeError::Hal(crate::hal::HalError::Store(
                    "commit latch poisoned".to_owned(),
                ))
            })?;
            if let Some(reason) = guard.as_ref() {
                return Err(NodeError::IndeterminateCommit(reason.clone()));
            }
        }
        let kv_ops = ops.into_iter().map(FabricKvOp::into_kv_op).collect();
        if let Err(err) = self.store.commit_batch(kv_ops).await {
            let msg = format!("fabric commit_batch indeterminate: {err}");
            if let Ok(mut guard) = self.commit_latch.lock() {
                *guard = Some(msg.clone());
            }
            return Err(NodeError::IndeterminateCommit(msg));
        }
        if let Err(err) = self.store.flush_durable().await {
            let msg = format!("fabric flush_durable indeterminate: {err}");
            if let Ok(mut guard) = self.commit_latch.lock() {
                *guard = Some(msg.clone());
            }
            return Err(NodeError::IndeterminateCommit(msg));
        }
        Ok(())
    }

    pub async fn scan_prefix(
        &self,
        bucket: u8,
        prefix: Vec<u8>,
        cursor: Option<PageCursor>,
        limit: NonZeroU32,
    ) -> Result<KvPage, NodeError> {
        Ok(self
            .store
            .scan_range(
                KvNamespace::Fabric(bucket),
                KeyRange { prefix },
                cursor,
                limit,
            )
            .await?)
    }
}

impl LocalNode {
    pub fn fabric_kv(&self) -> FabricKv {
        FabricKv {
            store: Arc::clone(&self.store),
            commit_latch: Arc::clone(&self.commit_latch),
            write_sweep_gate: Arc::clone(&self.write_sweep_gate),
        }
    }

    /// Reads an AEAD-sealed local KV entry from `NS_SEALED_LOCAL_KV` using the node master key.
    pub async fn get_sealed_local_kv(&self, key: &[u8]) -> Result<Option<Vec<u8>>, NodeError> {
        let (master_key, store_id) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            (unlocked.master_key.clone(), guard.store_id)
        };
        let Some(raw) = self.store.get(NS_SEALED_LOCAL_KV, key).await? else {
            return Ok(None);
        };
        let mut dec = Decoder::new(&raw);
        dec.array(2).map_err(KernelError::from)?;
        SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
        let boxed = AeadBox::decode(&mut dec).map_err(KernelError::from)?;
        dec.finish().map_err(KernelError::from)?;
        let aad = local_kv_aad(&store_id, key);
        let sym = SymmetricKey::from_bytes(*master_key);
        let pt = aead_decrypt(&sym, &boxed, &aad).map_err(KernelError::from)?;
        Ok(Some(pt.to_vec()))
    }

    /// Seals and durably writes a local KV entry under the node master key in `NS_SEALED_LOCAL_KV`.
    pub async fn put_sealed_local_kv(&self, key: &[u8], value: &[u8]) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let (master_key, store_id) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            (unlocked.master_key.clone(), guard.store_id)
        };
        let mut nonce = [0u8; 24];
        self.env.fill_random(&mut nonce);
        let aad = local_kv_aad(&store_id, key);
        let sym = SymmetricKey::from_bytes(*master_key);
        let boxed = aead_encrypt(&sym, ObjectNonce::from_bytes(nonce), &aad, value)
            .map_err(KernelError::from)?;
        let mut enc = Encoder::default();
        enc.array(2);
        SchemaVersion.encode(&mut enc);
        boxed.encode(&mut enc);
        self.persist_batch_durable(vec![KvWriteOp::Put {
            ns: NS_SEALED_LOCAL_KV,
            key: key.to_vec(),
            value: Bytes::from(enc.into_bytes()),
        }])
        .await?;
        Ok(())
    }

    /// Deletes a local KV entry from `NS_SEALED_LOCAL_KV`.
    pub async fn delete_sealed_local_kv(&self, key: &[u8]) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        {
            let guard = self.lock_inner()?;
            let _ = guard.unlocked()?;
        }
        self.persist_batch_durable(vec![KvWriteOp::Delete {
            ns: NS_SEALED_LOCAL_KV,
            key: key.to_vec(),
        }])
        .await?;
        Ok(())
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::future::Future;
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use super::*;
    use crate::hal::HalError;
    use crate::mem_hal::InMemoryRawStore;

    fn block_on<F: Future>(fut: F) -> F::Output {
        let mut cx = Context::from_waker(Waker::noop());
        let mut pinned = pin!(fut);
        match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(out) => out,
            Poll::Pending => panic!("in-memory future unexpectedly returned Pending"),
        }
    }

    #[test]
    fn fabric_kv_commit_fails_closed_when_commit_latch_is_poisoned() {
        let store = Arc::new(InMemoryRawStore::new());
        let latch = Arc::new(Mutex::new(None::<String>));
        let poison_latch = Arc::clone(&latch);
        let _ = std::thread::spawn(move || {
            let _guard = poison_latch.lock().expect("lock before panic");
            panic!("intentional poison");
        })
        .join();
        assert!(latch.is_poisoned());

        let kv = FabricKv {
            store: Arc::clone(&store) as Arc<dyn RawStorePort>,
            commit_latch: latch,
            write_sweep_gate: Arc::new(AsyncMutex::new(())),
        };
        let err = block_on(kv.commit(vec![FabricKvOp::Put {
            bucket: 7,
            key: b"k".to_vec(),
            value: Bytes::from_static(b"v"),
        }]))
        .expect_err("poisoned commit latch must fail closed");
        assert!(matches!(err, NodeError::Hal(HalError::Store(_))));
        assert!(
            block_on(store.get(KvNamespace::Fabric(7), b"k"))
                .expect("read store")
                .is_none(),
            "poisoned latch must prevent writing to underlying store"
        );
    }

    #[test]
    fn local_kv_aad_binds_store_id_and_key_against_row_swap() {
        let s1 = [0x11; 32];
        let s2 = [0x22; 32];
        assert_ne!(local_kv_aad(&s1, b"alpha"), local_kv_aad(&s1, b"beta"));
        assert_ne!(local_kv_aad(&s1, b"alpha"), local_kv_aad(&s2, b"alpha"));
        assert_eq!(local_kv_aad(&s1, b"alpha"), local_kv_aad(&s1, b"alpha"));
    }
}
