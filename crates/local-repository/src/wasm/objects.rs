use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

use protocol_types::cipher::CipherObjectV1;
use protocol_types::codec::WireValue;
use protocol_types::{LocalStoreId, ObjectId};
use replica_kernel::repository::{ObjectRepository, RepositoryError};
use wasm_bindgen::JsValue;
use web_sys::IdbTransactionMode;

use super::idb::{await_request, open_idb, read_uint8_vec};
use super::locks::{NamespaceGeneration, check_generation, current_namespace_access};
use super::namespace::schedule_background_flush;
use super::state::{
    MAX_OBJECT_CACHE_BYTES, META_OBJECT_STORE_ID, STORE_META, STORE_OBJECTS, SharedNamespaceState,
    WebMutation, shared_state,
};

/// Lazily fetches missing content-addressed objects from IndexedDB into the
/// bounded LRU cache in a single read-only transaction.
pub async fn prefetch_objects(namespace: &str, ids: &[ObjectId]) -> Result<usize, RepositoryError> {
    let access = current_namespace_access(namespace)?;
    let namespace = namespace.to_owned();
    let ids = ids.to_vec();
    access
        .run(async move { prefetch_owned_objects(&namespace, &ids).await })
        .await?
}

async fn prefetch_owned_objects(
    namespace: &str,
    ids: &[ObjectId],
) -> Result<usize, RepositoryError> {
    let state = shared_state(namespace)?;
    let (missing, generation): (Vec<(ObjectId, String)>, NamespaceGeneration) = {
        let guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
        guard.ensure_usable()?;
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for &id in ids {
            let key = hex::encode(id.as_bytes());
            if guard.object_ids.contains(&key)
                && !guard.object_cache.contains_key(&key)
                && seen.insert(key.clone())
            {
                out.push((id, key));
            }
        }
        (
            out,
            NamespaceGeneration {
                owner: guard.owner.ok_or(RepositoryError::OutcomeUnknown)?,
                failure_generation: guard.failure_generation,
            },
        )
    };
    if missing.is_empty() {
        return Ok(0);
    }

    let db = open_idb(namespace).await?;
    let tx = db
        .transaction_with_str_and_mode(STORE_OBJECTS, IdbTransactionMode::Readonly)
        .map_err(|_| RepositoryError::Unavailable)?;
    let obj_store = tx
        .object_store(STORE_OBJECTS)
        .map_err(|_| RepositoryError::Unavailable)?;
    let mut requests = Vec::with_capacity(missing.len());
    for (id, key) in missing {
        let req = obj_store
            .get(&JsValue::from_str(&key))
            .map_err(|_| RepositoryError::Unavailable)?;
        requests.push((id, key, req));
    }

    let mut fetched = Vec::with_capacity(requests.len());
    for (id, key, req) in requests {
        let val = await_request(req).await?;
        if val.is_null() || val.is_undefined() {
            return Err(RepositoryError::Corrupt);
        }
        let bytes = read_uint8_vec(&val)?;
        if ObjectId::for_stored_object(&bytes) != id {
            return Err(RepositoryError::Corrupt);
        }
        fetched.push((id, key, bytes));
    }

    let count = fetched.len();
    let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
    check_generation(namespace, generation, &guard)?;
    for (id, key, bytes) in fetched {
        guard.cache_misses.remove(&id);
        if guard.object_ids.contains(&key) {
            guard.cache_insert(key, bytes);
        }
    }
    Ok(count)
}

pub fn pin_objects(namespace: &str, ids: &[ObjectId]) -> Result<(), RepositoryError> {
    let state = shared_state(namespace)?;
    let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
    for id in ids {
        guard.pinned_objects.insert(hex::encode(id.as_bytes()));
    }
    Ok(())
}

pub fn unpin_objects(namespace: &str, ids: &[ObjectId]) -> Result<(), RepositoryError> {
    let state = shared_state(namespace)?;
    let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
    for id in ids {
        guard.pinned_objects.remove(&hex::encode(id.as_bytes()));
    }
    guard.evict_to_budget(MAX_OBJECT_CACHE_BYTES);
    Ok(())
}

pub fn clear_cache_misses(namespace: &str) {
    if let Ok(state) = shared_state(namespace)
        && let Ok(mut guard) = state.lock()
    {
        guard.cache_misses.clear();
    }
}

pub fn take_cache_misses(namespace: &str) -> Vec<ObjectId> {
    let Ok(state) = shared_state(namespace) else {
        return Vec::new();
    };
    let Ok(mut guard) = state.lock() else {
        return Vec::new();
    };
    std::mem::take(&mut guard.cache_misses)
        .into_iter()
        .collect()
}

/// Synchronous IndexedDB-backed content-addressed encrypted object store for `wasm32`.
pub struct WebObjectRepository {
    pub(super) namespace: String,
    pub(super) store: LocalStoreId,
    pub(super) state: Arc<Mutex<SharedNamespaceState>>,
}

impl WebObjectRepository {
    pub fn create(
        namespace: impl Into<String>,
        store: LocalStoreId,
    ) -> Result<Self, RepositoryError> {
        let namespace = namespace.into();
        let state = shared_state(&namespace)?;
        {
            let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
            if guard.open_object_writer {
                return Err(RepositoryError::Busy);
            }
            if guard.recovery_required {
                return Err(RepositoryError::OutcomeUnknown);
            }
            if guard.meta.contains_key(META_OBJECT_STORE_ID) {
                return Err(RepositoryError::Conflict);
            }
            let bytes = store.as_bytes().to_vec();
            guard
                .meta
                .insert(META_OBJECT_STORE_ID.to_owned(), bytes.clone());
            guard.queue(WebMutation::Put {
                store: STORE_META,
                key: META_OBJECT_STORE_ID.to_owned(),
                value: bytes,
            });
            guard.open_object_writer = true;
        }
        schedule_background_flush(&namespace);
        Ok(Self {
            namespace,
            store,
            state,
        })
    }

    pub fn open(namespace: impl Into<String>) -> Result<Self, RepositoryError> {
        let namespace = namespace.into();
        let state = shared_state(&namespace)?;
        let store = {
            let mut guard = state.lock().map_err(|_| RepositoryError::Unavailable)?;
            if guard.open_object_writer {
                return Err(RepositoryError::Busy);
            }
            if guard.recovery_required {
                return Err(RepositoryError::OutcomeUnknown);
            }
            let raw = guard
                .meta
                .get(META_OBJECT_STORE_ID)
                .ok_or(RepositoryError::Corrupt)?;
            let arr: [u8; 32] = raw
                .as_slice()
                .try_into()
                .map_err(|_| RepositoryError::Corrupt)?;
            guard.open_object_writer = true;
            LocalStoreId::from_bytes(arr)
        };
        Ok(Self {
            namespace,
            store,
            state,
        })
    }

    pub fn exists_in_namespace(namespace: &str) -> bool {
        shared_state(namespace)
            .ok()
            .and_then(|s| {
                s.lock()
                    .ok()
                    .map(|g| g.meta.contains_key(META_OBJECT_STORE_ID))
            })
            .unwrap_or(false)
    }
}

impl Drop for WebObjectRepository {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.state.lock() {
            guard.open_object_writer = false;
        }
    }
}

impl ObjectRepository for WebObjectRepository {
    fn store_id(&self) -> LocalStoreId {
        self.store
    }

    fn recover(&mut self) -> Result<(), RepositoryError> {
        let guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        if guard.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        Ok(())
    }

    fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        if guard.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        let id_hex = hex::encode(id.as_bytes());
        if !guard.object_ids.contains(&id_hex) {
            return Ok(None);
        }
        let Some(bytes) = guard.object_cache.get(&id_hex).cloned() else {
            guard.cache_misses.insert(id);
            return Err(RepositoryError::Unavailable);
        };
        guard.cache_touch(&id_hex);
        if ObjectId::for_stored_object(&bytes) != id {
            return Err(RepositoryError::Corrupt);
        }
        let object =
            CipherObjectV1::from_canonical_bytes(&bytes).map_err(|_| RepositoryError::Corrupt)?;
        Ok(Some(object))
    }

    fn publish(&mut self, object: &CipherObjectV1) -> Result<ObjectId, RepositoryError> {
        object
            .validate()
            .map_err(|_| RepositoryError::InvalidTransaction)?;
        let bytes = object.to_canonical_bytes();
        let id = ObjectId::for_stored_object(&bytes);
        let id_hex = hex::encode(id.as_bytes());
        if let Some(existing) = self.read(id)? {
            if existing != *object {
                return Err(RepositoryError::Corrupt);
            }
            return Ok(id);
        }
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        if guard.recovery_required {
            return Err(RepositoryError::OutcomeUnknown);
        }
        guard.object_ids.insert(id_hex.clone());
        guard.unflushed_objects.insert(id_hex.clone());
        guard.cache_misses.remove(&id);
        guard.cache_insert(id_hex.clone(), bytes.clone());
        guard.queue(WebMutation::Put {
            store: STORE_OBJECTS,
            key: id_hex,
            value: bytes,
        });
        drop(guard);
        schedule_background_flush(&self.namespace);
        Ok(id)
    }

    fn remove(&mut self, id: ObjectId) -> Result<(), RepositoryError> {
        self.remove_batch(&[id])
    }

    fn remove_batch(&mut self, ids: &[ObjectId]) -> Result<(), RepositoryError> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut any_removed = false;
        let mut guard = self
            .state
            .lock()
            .map_err(|_| RepositoryError::Unavailable)?;
        guard.ensure_usable()?;
        for &id in ids {
            let id_hex = hex::encode(id.as_bytes());
            if guard.object_ids.remove(&id_hex) {
                guard.cache_remove(&id_hex);
                guard.cache_misses.remove(&id);
                guard.queue(WebMutation::Delete {
                    store: STORE_OBJECTS,
                    key: id_hex,
                });
                any_removed = true;
            }
        }
        drop(guard);
        if any_removed {
            schedule_background_flush(&self.namespace);
        }
        Ok(())
    }
}
