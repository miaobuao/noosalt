#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

//! Peripheral domain-agnostic storage driver implementing ONLY `node_substrate::hal::RawStorePort`
//!:
//! - Native: SQLite WAL (`PRAGMA synchronous=FULL`, `fullfsync=ON`, exclusive writer lock) with
//!   ordered KV table (`WITHOUT ROWID`) and flat content-addressed opaque Blob chunk table.
//! - Web (`wasm32`): Strict-durability IndexedDB (`durability: "strict"`) with synchronized
//!   in-memory read index and atomic write-through batches.

#[cfg(not(target_arch = "wasm32"))]
mod sqlite;
#[cfg(not(target_arch = "wasm32"))]
pub use sqlite::SqliteRawStore;

#[cfg(target_arch = "wasm32")]
mod wasm;
#[cfg(target_arch = "wasm32")]
pub use wasm::WasmIdbRawStore;
