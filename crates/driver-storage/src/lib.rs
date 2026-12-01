#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

//! Peripheral domain-agnostic storage driver implementing ONLY `node_substrate::hal::RawStorePort`:
//! - Native: SQLite WAL (`PRAGMA synchronous=FULL`, `fullfsync=ON`, exclusive writer lock) for
//!   ordered KV metadata (`WITHOUT ROWID`), paired with a 2-level hex-sharded content-addressed
//!   filesystem blob store (`blobs/<aa>/<bb>/<64-hex>`) for zero-amplification large blob I/O.
//! - Web (`wasm32`): Strict-durability IndexedDB (`durability: "strict"`) for ordered KV metadata,
//!   paired with OPFS content-addressed sharded blob files (with IndexedDB fallback).

use std::sync::Arc;

use node_substrate::hal::{HalError, RawStorePort};

#[cfg(not(target_arch = "wasm32"))]
mod fs_blobs;
#[cfg(not(target_arch = "wasm32"))]
mod sqlite;
#[cfg(not(target_arch = "wasm32"))]
pub use sqlite::SqliteRawStore;

#[cfg(target_arch = "wasm32")]
mod opfs_blobs;
#[cfg(target_arch = "wasm32")]
mod wasm;
#[cfg(target_arch = "wasm32")]
pub use wasm::WasmIdbRawStore;

/// Opens the platform raw store (`SqliteRawStore` on native, `WasmIdbRawStore` on wasm32).
pub async fn open_platform_store(data_dir: &str) -> Result<Arc<dyn RawStorePort>, HalError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let dir = std::path::Path::new(data_dir);
        std::fs::create_dir_all(dir)
            .map_err(|e| HalError::Store(format!("create data_dir: {e}")))?;
        Ok(Arc::new(SqliteRawStore::open(dir)?))
    }
    #[cfg(target_arch = "wasm32")]
    {
        let ns = data_dir.to_owned();
        let store =
            send_wrapper::SendWrapper::new(async move { WasmIdbRawStore::open(&ns).await }).await?;
        Ok(Arc::new(store))
    }
}

#[cfg(target_arch = "wasm32")]
pub async fn read_web_registry(root_key: &str) -> Result<Option<Vec<u8>>, HalError> {
    let key = root_key.to_owned();
    send_wrapper::SendWrapper::new(async move { wasm::read_web_registry(&key).await }).await
}

#[cfg(target_arch = "wasm32")]
pub async fn write_web_registry(root_key: &str, bytes: &[u8]) -> Result<(), HalError> {
    let key = root_key.to_owned();
    let payload = bytes.to_vec();
    send_wrapper::SendWrapper::new(async move { wasm::write_web_registry(&key, &payload).await })
        .await
}

#[cfg(target_arch = "wasm32")]
pub async fn destroy_namespace(data_dir: &str) -> Result<(), HalError> {
    let ns = data_dir.to_owned();
    send_wrapper::SendWrapper::new(async move { wasm::destroy_namespace(&ns).await }).await
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn read_web_registry(_root_key: &str) -> Result<Option<Vec<u8>>, HalError> {
    Ok(None)
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn write_web_registry(_root_key: &str, _bytes: &[u8]) -> Result<(), HalError> {
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
pub async fn destroy_namespace(data_dir: &str) -> Result<(), HalError> {
    let path = std::path::Path::new(data_dir);
    if path.exists() {
        std::fs::remove_dir_all(path)
            .map_err(|e| HalError::Store(format!("remove account dir: {e}")))?;
    }
    Ok(())
}
