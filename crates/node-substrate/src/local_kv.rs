//! Scoped Fabric KV (`FabricKv` restricted to `KvNamespace::Fabric`),
//! scoped Service KV (`ServiceKv` restricted to `KvNamespace::Service`), and
//! node-master-key AEAD-sealed local KV (`NS_SEALED_LOCAL_KV`).

use std::num::{NonZeroU32, NonZeroU64};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use replica_kernel::{
    AeadBox, Decoder, Encoder, KernelError, ObjectNonce, SchemaVersion, SymmetricKey, WireValue,
    aead_decrypt, aead_encrypt,
};
use tokio::sync::Mutex as AsyncMutex;
use zeroize::Zeroizing;

use crate::hal::{
    HalError, KeyRange, KvNamespace, KvPage, KvWriteOp, PageCursor, RawStorePort, ScanDirection,
    StorageGateAction, encode_storage_version, evaluate_storage_gate, storage_gate_error_to_hal,
};
use crate::lifecycle::{LocalNode, NodeError};
use crate::store_schema::{NS_SEALED_LOCAL_KV, local_kv_aad, service_kv_aad};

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

/// Restricted write operation scoped exclusively to `KvNamespace::Service(bucket)`.
/// Prevents service components from ever mutating `KvNamespace::Kernel`, `KvNamespace::Fabric`,
/// or `KvNamespace::TransportSecret`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServiceKvOp {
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

impl ServiceKvOp {
    pub(crate) fn into_kv_op(self) -> KvWriteOp {
        match self {
            Self::Put { bucket, key, value } => KvWriteOp::Put {
                ns: KvNamespace::Service(bucket),
                key,
                value,
            },
            Self::Delete { bucket, key } => KvWriteOp::Delete {
                ns: KvNamespace::Service(bucket),
                key,
            },
        }
    }
}

/// Scoped KV handle restricting reads and writes to `KvNamespace::Service`.
/// Shares `LocalNode`'s `commit_latch` and `write_sweep_gate` so service commits are linearized
/// against `recover_from_store()`, `lock()`, and `forget_domain()`, and blocked when indeterminate.
#[derive(Clone)]
pub struct ServiceKv {
    pub(crate) store: Arc<dyn RawStorePort>,
    pub(crate) commit_latch: Arc<Mutex<Option<String>>>,
    pub(crate) write_sweep_gate: Arc<AsyncMutex<()>>,
}

impl ServiceKv {
    pub async fn get(&self, bucket: u8, key: &[u8]) -> Result<Option<Bytes>, NodeError> {
        Ok(self.store.get(KvNamespace::Service(bucket), key).await?)
    }

    pub async fn commit(&self, ops: Vec<ServiceKvOp>) -> Result<(), NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.commit_locked(ops).await
    }

    async fn commit_locked(&self, ops: Vec<ServiceKvOp>) -> Result<(), NodeError> {
        {
            let guard = self
                .commit_latch
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("commit latch poisoned".to_owned())))?;
            if let Some(reason) = guard.as_ref() {
                return Err(NodeError::IndeterminateCommit(reason.clone()));
            }
        }
        let kv_ops = ops.into_iter().map(ServiceKvOp::into_kv_op).collect();
        if let Err(err) = self.store.commit_batch(kv_ops).await {
            let msg = format!("service commit_batch indeterminate: {err}");
            if let Ok(mut guard) = self.commit_latch.lock() {
                *guard = Some(msg.clone());
            }
            return Err(NodeError::IndeterminateCommit(msg));
        }
        if let Err(err) = self.store.flush_durable().await {
            let msg = format!("service flush_durable indeterminate: {err}");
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
                KvNamespace::Service(bucket),
                KeyRange { prefix },
                cursor,
                limit,
            )
            .await?)
    }

    pub async fn scan_prefix_dir(
        &self,
        bucket: u8,
        prefix: Vec<u8>,
        direction: ScanDirection,
        cursor: Option<PageCursor>,
        limit: NonZeroU32,
    ) -> Result<KvPage, NodeError> {
        Ok(self
            .store
            .scan_range_dir(
                KvNamespace::Service(bucket),
                KeyRange { prefix },
                direction,
                cursor,
                limit,
            )
            .await?)
    }

    pub async fn delete_range(
        &self,
        bucket: u8,
        start_inclusive: Vec<u8>,
        end_inclusive: Vec<u8>,
    ) -> Result<u64, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        {
            let guard = self
                .commit_latch
                .lock()
                .map_err(|_| NodeError::Hal(HalError::Store("commit latch poisoned".to_owned())))?;
            if let Some(reason) = guard.as_ref() {
                return Err(NodeError::IndeterminateCommit(reason.clone()));
            }
        }
        let deleted = match self
            .store
            .delete_range(KvNamespace::Service(bucket), start_inclusive, end_inclusive)
            .await
        {
            Ok(n) => n,
            Err(err) => {
                let msg = format!("service delete_range indeterminate: {err}");
                if let Ok(mut guard) = self.commit_latch.lock() {
                    *guard = Some(msg.clone());
                }
                return Err(NodeError::IndeterminateCommit(msg));
            }
        };
        if let Err(err) = self.store.flush_durable().await {
            let msg = format!("service delete_range flush_durable indeterminate: {err}");
            if let Ok(mut guard) = self.commit_latch.lock() {
                *guard = Some(msg.clone());
            }
            return Err(NodeError::IndeterminateCommit(msg));
        }
        Ok(deleted)
    }

    /// Evaluates the linear monotonic storage version gate across a service component's
    /// `(meta_bucket, data_buckets)` namespace before any seed creation, write, or recovery.
    ///
    /// - When `version_key` is absent and `meta_bucket` plus all `data_buckets` are empty,
    ///   stamps `supported_version` durably and returns `Ok(StorageGateAction::Bootstrap(supported_version))`.
    /// - When `version_key` matches `supported_version`, returns `Ok(StorageGateAction::Ready)`.
    /// - When `version_key` is missing on a non-empty namespace, malformed, or newer than
    ///   `supported_version`, fails closed with `NodeError::Hal(HalError::VersionTooNew { .. })`
    ///   or `NodeError::Hal(HalError::Corrupt(..))`.
    pub async fn ensure_storage_version(
        &self,
        meta_bucket: u8,
        version_key: &[u8],
        data_buckets: &[u8],
        context: &str,
        supported_version: NonZeroU64,
    ) -> Result<StorageGateAction, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        let stored_ver = self.get(meta_bucket, version_key).await?;
        let is_store_empty = if stored_ver.is_none() {
            let one = NonZeroU32::MIN;
            let mut empty = self
                .scan_prefix(meta_bucket, Vec::new(), None, one)
                .await?
                .entries()
                .is_empty();
            if empty {
                for &bucket in data_buckets {
                    if bucket == meta_bucket {
                        continue;
                    }
                    if !self
                        .scan_prefix(bucket, Vec::new(), None, one)
                        .await?
                        .entries()
                        .is_empty()
                    {
                        empty = false;
                        break;
                    }
                }
            }
            empty
        } else {
            false
        };
        let action =
            evaluate_storage_gate(stored_ver.as_deref(), is_store_empty, supported_version)
                .map_err(|err| NodeError::Hal(storage_gate_error_to_hal(context, err)))?;
        if let StorageGateAction::Bootstrap(ver) = action {
            self.commit_locked(vec![ServiceKvOp::Put {
                bucket: meta_bucket,
                key: version_key.to_vec(),
                value: Bytes::copy_from_slice(&encode_storage_version(ver)),
            }])
            .await?;
        }
        Ok(action)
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

    pub fn service_kv(&self) -> ServiceKv {
        ServiceKv {
            store: Arc::clone(&self.store),
            commit_latch: Arc::clone(&self.commit_latch),
            write_sweep_gate: Arc::clone(&self.write_sweep_gate),
        }
    }

    /// AEAD-seals a service KV value under the unlocked node master key, binding AAD to
    /// `(store_id, bucket, key)` so ciphertexts cannot be swapped across buckets, keys, or stores.
    pub fn seal_service_kv_value(
        &self,
        bucket: u8,
        key: &[u8],
        plaintext: &[u8],
    ) -> Result<Bytes, NodeError> {
        let (master_key, store_id) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            (unlocked.master_key.clone(), guard.store_id)
        };
        let mut nonce = [0u8; 24];
        self.env.fill_random(&mut nonce);
        let aad = service_kv_aad(&store_id, bucket, key);
        let sym = SymmetricKey::from_bytes(*master_key);
        let boxed = aead_encrypt(&sym, ObjectNonce::from_bytes(nonce), &aad, plaintext)
            .map_err(KernelError::from)?;
        let mut enc = Encoder::default();
        enc.array(2);
        SchemaVersion.encode(&mut enc);
        boxed.encode(&mut enc);
        Ok(Bytes::from(enc.into_bytes()))
    }

    /// Unseals a service KV value previously created by [`Self::seal_service_kv_value`].
    pub fn unseal_service_kv_value(
        &self,
        bucket: u8,
        key: &[u8],
        raw: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, NodeError> {
        let (master_key, store_id) = {
            let guard = self.lock_inner()?;
            let unlocked = guard.unlocked()?;
            (unlocked.master_key.clone(), guard.store_id)
        };
        let mut dec = Decoder::new(raw);
        dec.array(2).map_err(KernelError::from)?;
        SchemaVersion::decode(&mut dec).map_err(KernelError::from)?;
        let boxed = AeadBox::decode(&mut dec).map_err(KernelError::from)?;
        dec.finish().map_err(KernelError::from)?;
        let aad = service_kv_aad(&store_id, bucket, key);
        let sym = SymmetricKey::from_bytes(*master_key);
        let pt = aead_decrypt(&sym, &boxed, &aad).map_err(KernelError::from)?;
        Ok(pt)
    }

    /// Loads or durably creates an AEAD-sealed 32-byte seed in `KvNamespace::Service(bucket)` under
    /// the unlocked node master key (wire-compatible with `node_substrate::load_or_create_sealed_seed_32`).
    pub async fn load_or_create_sealed_service_seed_32(
        &self,
        bucket: u8,
        key: &[u8],
    ) -> Result<Zeroizing<[u8; 32]>, NodeError> {
        let _gate = self.write_sweep_gate.lock().await;
        self.check_commit_healthy()?;
        let master_key = {
            let guard = self.lock_inner()?;
            guard.unlocked()?.master_key.clone()
        };
        let ns = KvNamespace::Service(bucket);
        let sym_key = SymmetricKey::from_bytes(*master_key);
        let aad = crate::sealed_seed_aad(ns, key);
        if let Some(bytes) = self.store.get(ns, key).await? {
            let boxed = AeadBox::from_canonical_bytes(&bytes)
                .map_err(|_| HalError::Corrupt("corrupt sealed 32-byte service seed".into()))?;
            let plain = Zeroizing::new(
                aead_decrypt(&sym_key, &boxed, &aad)
                    .map_err(|_| HalError::Key("failed to unseal 32-byte service seed".into()))?,
            );
            if plain.len() != 32 {
                return Err(NodeError::Hal(HalError::Corrupt(format!(
                    "corrupt unsealed 32-byte service seed (got {} bytes)",
                    plain.len()
                ))));
            }
            let mut seed = Zeroizing::new([0u8; 32]);
            seed.copy_from_slice(&plain);
            return Ok(seed);
        }
        let mut fresh = Zeroizing::new([0u8; 32]);
        let mut nonce = [0u8; 24];
        self.env.fill_random(&mut *fresh);
        self.env.fill_random(&mut nonce);
        let boxed = aead_encrypt(&sym_key, ObjectNonce::from_bytes(nonce), &aad, &*fresh)
            .map_err(|_| HalError::Key("failed to seal 32-byte service seed".into()))?;
        self.persist_batch_durable(vec![KvWriteOp::Put {
            ns,
            key: key.to_vec(),
            value: Bytes::from(boxed.to_canonical_bytes()),
        }])
        .await?;
        Ok(fresh)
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

    #[test]
    fn service_kv_aad_binds_store_bucket_and_key_against_swap() {
        let s1 = [0x11; 32];
        let s2 = [0x22; 32];
        assert_ne!(
            service_kv_aad(&s1, 0, b"alpha"),
            service_kv_aad(&s1, 1, b"alpha")
        );
        assert_ne!(
            service_kv_aad(&s1, 0, b"alpha"),
            service_kv_aad(&s1, 0, b"beta")
        );
        assert_ne!(
            service_kv_aad(&s1, 0, b"alpha"),
            service_kv_aad(&s2, 0, b"alpha")
        );
        assert_eq!(
            service_kv_aad(&s1, 9, b"alpha"),
            service_kv_aad(&s1, 9, b"alpha")
        );
    }

    #[test]
    fn service_kv_round_trip_scan_delete_range_and_namespace_isolation() {
        let store = Arc::new(InMemoryRawStore::new());
        let service_kv = ServiceKv {
            store: Arc::clone(&store) as Arc<dyn RawStorePort>,
            commit_latch: Arc::new(Mutex::new(None)),
            write_sweep_gate: Arc::new(AsyncMutex::new(())),
        };
        let fabric_kv = FabricKv {
            store: Arc::clone(&store) as Arc<dyn RawStorePort>,
            commit_latch: Arc::new(Mutex::new(None)),
            write_sweep_gate: Arc::new(AsyncMutex::new(())),
        };

        // Seed colliding keys across Kernel, Fabric, TransportSecret, and Service(0/42/255).
        block_on(store.commit_batch(vec![
            KvWriteOp::Put {
                ns: KvNamespace::Kernel(0),
                key: b"shared".to_vec(),
                value: Bytes::from_static(b"kernel"),
            },
            KvWriteOp::Put {
                ns: KvNamespace::TransportSecret,
                key: b"shared".to_vec(),
                value: Bytes::from_static(b"transport"),
            },
        ]))
        .expect("seed kernel/transport");
        block_on(fabric_kv.commit(vec![FabricKvOp::Put {
            bucket: 0,
            key: b"shared".to_vec(),
            value: Bytes::from_static(b"fabric"),
        }]))
        .expect("seed fabric");

        block_on(service_kv.commit(vec![
            ServiceKvOp::Put {
                bucket: 0,
                key: b"shared".to_vec(),
                value: Bytes::from_static(b"service-0"),
            },
            ServiceKvOp::Put {
                bucket: 42,
                key: b"reg/a".to_vec(),
                value: Bytes::from_static(b"val-a"),
            },
            ServiceKvOp::Put {
                bucket: 42,
                key: b"reg/b".to_vec(),
                value: Bytes::from_static(b"val-b"),
            },
            ServiceKvOp::Put {
                bucket: 42,
                key: b"reg/c".to_vec(),
                value: Bytes::from_static(b"val-c"),
            },
            ServiceKvOp::Put {
                bucket: 42,
                key: b"other/z".to_vec(),
                value: Bytes::from_static(b"val-z"),
            },
            ServiceKvOp::Put {
                bucket: 255,
                key: b"tail".to_vec(),
                value: Bytes::from_static(b"service-255"),
            },
        ]))
        .expect("service commit");

        // Isolation across namespaces and buckets.
        assert_eq!(
            block_on(store.get(KvNamespace::Kernel(0), b"shared")).expect("kernel"),
            Some(Bytes::from_static(b"kernel"))
        );
        assert_eq!(
            block_on(store.get(KvNamespace::TransportSecret, b"shared")).expect("transport"),
            Some(Bytes::from_static(b"transport"))
        );
        assert_eq!(
            block_on(fabric_kv.get(0, b"shared")).expect("fabric"),
            Some(Bytes::from_static(b"fabric"))
        );
        assert_eq!(
            block_on(service_kv.get(0, b"shared")).expect("service-0"),
            Some(Bytes::from_static(b"service-0"))
        );
        assert_eq!(
            block_on(service_kv.get(255, b"tail")).expect("service-255"),
            Some(Bytes::from_static(b"service-255"))
        );

        // TransportSecret empty-prefix scan MUST NOT spill into Service(0), and Service(255)
        // empty-prefix scan MUST terminate cleanly at the top boundary.
        let transport_entries = block_on(store.scan_range(
            KvNamespace::TransportSecret,
            KeyRange { prefix: Vec::new() },
            None,
            NonZeroU32::new(16).expect("nz"),
        ))
        .expect("scan transport");
        assert_eq!(transport_entries.entries().len(), 1);
        assert_eq!(transport_entries.entries()[0].0, b"shared");

        let max_bucket_entries = block_on(service_kv.scan_prefix(
            255,
            Vec::new(),
            None,
            NonZeroU32::new(16).expect("nz"),
        ))
        .expect("scan service 255");
        assert_eq!(max_bucket_entries.entries().len(), 1);
        assert_eq!(max_bucket_entries.entries()[0].0, b"tail");

        // Forward and backward prefix pagination inside Service(42).
        let fwd = block_on(service_kv.scan_prefix(
            42,
            b"reg/".to_vec(),
            None,
            NonZeroU32::new(2).expect("nz"),
        ))
        .expect("fwd page 1");
        assert_eq!(fwd.entries().len(), 2);
        assert_eq!(fwd.entries()[0].0, b"reg/a");
        assert_eq!(fwd.entries()[1].0, b"reg/b");
        let fwd2 = block_on(service_kv.scan_prefix(
            42,
            b"reg/".to_vec(),
            fwd.next_cursor().cloned(),
            NonZeroU32::new(2).expect("nz"),
        ))
        .expect("fwd page 2");
        assert_eq!(fwd2.entries().len(), 1);
        assert_eq!(fwd2.entries()[0].0, b"reg/c");
        assert!(fwd2.next_cursor().is_none());

        let bwd = block_on(service_kv.scan_prefix_dir(
            42,
            b"reg/".to_vec(),
            ScanDirection::Backward,
            None,
            NonZeroU32::new(10).expect("nz"),
        ))
        .expect("bwd scan");
        let bwd_keys: Vec<Vec<u8>> = bwd.entries().iter().map(|(k, _)| k.clone()).collect();
        assert_eq!(
            bwd_keys,
            vec![b"reg/c".to_vec(), b"reg/b".to_vec(), b"reg/a".to_vec()]
        );

        // Range delete inside Service(42) deletes only [reg/a..=reg/b] and leaves sibling buckets intact.
        let deleted = block_on(service_kv.delete_range(42, b"reg/a".to_vec(), b"reg/b".to_vec()))
            .expect("delete range");
        assert_eq!(deleted, 2);
        assert!(
            block_on(service_kv.get(42, b"reg/a"))
                .expect("get a")
                .is_none()
        );
        assert!(
            block_on(service_kv.get(42, b"reg/b"))
                .expect("get b")
                .is_none()
        );
        assert_eq!(
            block_on(service_kv.get(42, b"reg/c")).expect("get c"),
            Some(Bytes::from_static(b"val-c"))
        );
        assert_eq!(
            block_on(service_kv.get(42, b"other/z")).expect("get z"),
            Some(Bytes::from_static(b"val-z"))
        );

        // Single-key delete via commit.
        block_on(service_kv.commit(vec![ServiceKvOp::Delete {
            bucket: 0,
            key: b"shared".to_vec(),
        }]))
        .expect("delete shared in service 0");
        assert!(
            block_on(service_kv.get(0, b"shared"))
                .expect("deleted")
                .is_none()
        );
        // Kernel, Fabric, and TransportSecret copies remain completely untouched.
        assert_eq!(
            block_on(store.get(KvNamespace::Kernel(0), b"shared")).expect("kernel intact"),
            Some(Bytes::from_static(b"kernel"))
        );
        assert_eq!(
            block_on(fabric_kv.get(0, b"shared")).expect("fabric intact"),
            Some(Bytes::from_static(b"fabric"))
        );
        assert_eq!(
            block_on(store.get(KvNamespace::TransportSecret, b"shared")).expect("transport intact"),
            Some(Bytes::from_static(b"transport"))
        );
    }

    #[test]
    fn service_kv_commit_and_delete_range_fail_closed_when_commit_latch_is_poisoned() {
        let store = Arc::new(InMemoryRawStore::new());
        block_on(store.commit_batch(vec![KvWriteOp::Put {
            ns: KvNamespace::Service(5),
            key: b"k".to_vec(),
            value: Bytes::from_static(b"existing"),
        }]))
        .expect("seed");

        let latch = Arc::new(Mutex::new(None::<String>));
        let poison_latch = Arc::clone(&latch);
        let _ = std::thread::spawn(move || {
            let _guard = poison_latch.lock().expect("lock before panic");
            panic!("intentional poison");
        })
        .join();
        assert!(latch.is_poisoned());

        let kv = ServiceKv {
            store: Arc::clone(&store) as Arc<dyn RawStorePort>,
            commit_latch: latch,
            write_sweep_gate: Arc::new(AsyncMutex::new(())),
        };
        let err_commit = block_on(kv.commit(vec![ServiceKvOp::Put {
            bucket: 5,
            key: b"k2".to_vec(),
            value: Bytes::from_static(b"v2"),
        }]))
        .expect_err("poisoned commit latch must fail closed on commit");
        assert!(matches!(err_commit, NodeError::Hal(HalError::Store(_))));

        let err_del = block_on(kv.delete_range(5, b"a".to_vec(), b"z".to_vec()))
            .expect_err("poisoned commit latch must fail closed on delete_range");
        assert!(matches!(err_del, NodeError::Hal(HalError::Store(_))));

        assert_eq!(
            block_on(store.get(KvNamespace::Service(5), b"k")).expect("existing intact"),
            Some(Bytes::from_static(b"existing"))
        );
        assert!(
            block_on(store.get(KvNamespace::Service(5), b"k2"))
                .expect("k2 not written")
                .is_none()
        );
    }

    #[test]
    fn service_kv_ensure_storage_version_enforces_v1_too_new_and_non_empty_missing() {
        use crate::hal::STORAGE_VERSION_V1;

        let store = Arc::new(InMemoryRawStore::new());
        let kv = ServiceKv {
            store: Arc::clone(&store) as Arc<dyn RawStorePort>,
            commit_latch: Arc::new(Mutex::new(None)),
            write_sweep_gate: Arc::new(AsyncMutex::new(())),
        };

        // 1. Fresh empty service namespace bootstraps STORAGE_VERSION_V1 and stamps it.
        let action = block_on(kv.ensure_storage_version(
            10,
            b"schema_ver",
            &[11, 12],
            "service test store",
            STORAGE_VERSION_V1,
        ))
        .expect("bootstrap v1");
        assert_eq!(action, StorageGateAction::Bootstrap(STORAGE_VERSION_V1));

        // 2. Subsequent check returns Ready.
        let ready = block_on(kv.ensure_storage_version(
            10,
            b"schema_ver",
            &[11, 12],
            "service test store",
            STORAGE_VERSION_V1,
        ))
        .expect("ready v1");
        assert_eq!(ready, StorageGateAction::Ready);

        // 3. Future version (v2) propagates VersionTooNew fail-closed.
        let v2 = NonZeroU64::new(2).expect("nz");
        block_on(kv.commit(vec![ServiceKvOp::Put {
            bucket: 10,
            key: b"schema_ver".to_vec(),
            value: Bytes::copy_from_slice(&encode_storage_version(v2)),
        }]))
        .expect("stamp v2");
        let err_new = block_on(kv.ensure_storage_version(
            10,
            b"schema_ver",
            &[11, 12],
            "service test store",
            STORAGE_VERSION_V1,
        ))
        .expect_err("v2 must fail closed as VersionTooNew");
        assert_eq!(
            err_new,
            NodeError::Hal(HalError::VersionTooNew {
                found: Some(v2),
                supported: STORAGE_VERSION_V1,
            })
        );

        // 4. Missing version key on a non-empty data bucket fails closed as Corrupt.
        block_on(kv.commit(vec![
            ServiceKvOp::Delete {
                bucket: 10,
                key: b"schema_ver".to_vec(),
            },
            ServiceKvOp::Put {
                bucket: 12,
                key: b"orphan_row".to_vec(),
                value: Bytes::from_static(b"data"),
            },
        ]))
        .expect("seed unversioned data bucket");
        let err_missing = block_on(kv.ensure_storage_version(
            10,
            b"schema_ver",
            &[11, 12],
            "service test store",
            STORAGE_VERSION_V1,
        ))
        .expect_err("non-empty unversioned service store must fail closed");
        assert!(matches!(err_missing, NodeError::Hal(HalError::Corrupt(_))));
    }

    #[test]
    fn local_node_sealed_service_kv_and_seeds_enforce_aad_and_lock() {
        use crate::hal::{EnvPort, KeyPort};
        use crate::mem_hal::{DeterministicEnv, InMemoryKey, InMemoryNetHub};
        use replica_kernel::EndpointId;

        let env_dyn: Arc<dyn EnvPort> = Arc::new(DeterministicEnv::new(1, 1_700_000_000_000));
        let store_dyn: Arc<dyn RawStorePort> = Arc::new(InMemoryRawStore::new());
        let key_dyn: Arc<dyn KeyPort> = Arc::new(InMemoryKey::from_seed([0x33; 32]));
        let hub = InMemoryNetHub::new();
        let net = hub.register_endpoint(EndpointId::from_bytes([0x01; 32]));
        let node = block_on(LocalNode::open_store(
            net,
            Arc::clone(&store_dyn),
            Arc::clone(&key_dyn),
            Arc::clone(&env_dyn),
        ))
        .expect("open local node");
        assert!(matches!(
            node.seal_service_kv_value(7, b"entry-1", b"before-init"),
            Err(NodeError::Locked)
        ));
        let user = replica_kernel::UserIdentity::from_seed([0x55; 32]);
        let _ = block_on(node.initialize_identity(&user, [0x66; 32])).expect("init identity");

        // Sealed service KV value round-trip + cross-bucket/cross-key swap rejection.
        let ct = node
            .seal_service_kv_value(7, b"entry-1", b"sensitive-payload")
            .expect("seal service kv");
        let pt = node
            .unseal_service_kv_value(7, b"entry-1", &ct)
            .expect("unseal service kv");
        assert_eq!(pt.as_slice(), b"sensitive-payload");
        assert!(
            node.unseal_service_kv_value(8, b"entry-1", &ct).is_err(),
            "cross-bucket ciphertext swap must fail closed"
        );
        assert!(
            node.unseal_service_kv_value(7, b"entry-2", &ct).is_err(),
            "cross-key ciphertext swap must fail closed"
        );

        // Sealed service 32-byte seed round-trip + wire-compatibility with load_or_create_sealed_seed_32.
        let seed_a =
            block_on(node.load_or_create_sealed_service_seed_32(3, b"service_signer_seed_v1"))
                .expect("create service seed");
        let seed_b =
            block_on(node.load_or_create_sealed_service_seed_32(3, b"service_signer_seed_v1"))
                .expect("reload service seed");
        assert_eq!(*seed_a, *seed_b);
        let seed_compat = block_on(crate::load_or_create_sealed_seed_32(
            &store_dyn,
            &key_dyn,
            env_dyn.as_ref(),
            KvNamespace::Service(3),
            b"service_signer_seed_v1",
        ))
        .expect("reload via top-level sealed seed helper");
        assert_eq!(*seed_a, *seed_compat);

        // Sealed local KV helpers round-trip and delete.
        block_on(node.put_sealed_local_kv(b"local-cfg", b"cfg-bytes")).expect("put sealed local");
        assert_eq!(
            block_on(node.get_sealed_local_kv(b"local-cfg")).expect("get sealed local"),
            Some(b"cfg-bytes".to_vec())
        );
        block_on(node.delete_sealed_local_kv(b"local-cfg")).expect("delete sealed local");
        assert_eq!(
            block_on(node.get_sealed_local_kv(b"local-cfg")).expect("get deleted sealed local"),
            None
        );

        // Locking node fails closed for service sealing, unsealing, and seed loading.
        block_on(node.lock()).expect("lock node");
        assert!(matches!(
            node.seal_service_kv_value(7, b"entry-1", b"x"),
            Err(NodeError::Locked)
        ));
        assert!(matches!(
            node.unseal_service_kv_value(7, b"entry-1", &ct),
            Err(NodeError::Locked)
        ));
        assert!(matches!(
            block_on(node.load_or_create_sealed_service_seed_32(3, b"service_signer_seed_v1")),
            Err(NodeError::Locked)
        ));
    }
}
