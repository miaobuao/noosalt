//! Scoped Fabric KV handle (`FabricKv` restricted to `KvNamespace::Fabric`) and
//! node-master-key AEAD-sealed local KV (`NS_SEALED_LOCAL_KV`).

use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use replica_kernel::{
    AeadBox, Decoder, Encoder, KernelError, ObjectNonce, SchemaVersion, SymmetricKey, WireValue,
    aead_decrypt, aead_encrypt,
};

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
/// Shares `LocalNode`'s `commit_latch` so indeterminate commit state blocks all `FabricKv` writes too.
#[derive(Clone)]
pub struct FabricKv {
    pub(crate) store: Arc<dyn RawStorePort>,
    pub(crate) commit_latch: Arc<Mutex<Option<String>>>,
}

impl FabricKv {
    pub async fn get(&self, bucket: u8, key: &[u8]) -> Result<Option<Bytes>, NodeError> {
        Ok(self.store.get(KvNamespace::Fabric(bucket), key).await?)
    }

    pub async fn commit(&self, ops: Vec<FabricKvOp>) -> Result<(), NodeError> {
        if let Ok(guard) = self.commit_latch.lock()
            && let Some(reason) = guard.as_ref()
        {
            return Err(NodeError::IndeterminateCommit(reason.clone()));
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
