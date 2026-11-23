#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::let_underscore_must_use
    )
)]

//! Durable opaque-record adapters. No resource or authorization decisions live
//! here. Unsupported platforms have no in-memory durability fallback.

#[cfg(not(target_arch = "wasm32"))]
mod objects;
#[cfg(not(target_arch = "wasm32"))]
mod sqlite;
#[cfg(not(target_arch = "wasm32"))]
mod writer;

pub mod wasm_fencing;

pub use replica_kernel::repository::RepositoryError;

#[cfg(not(target_arch = "wasm32"))]
pub use objects::FileObjectRepository;
#[cfg(not(target_arch = "wasm32"))]
pub use sqlite::{
    SqliteCreateFailure, SqliteCreateReservation, SqliteInstallation, SqliteInstallationRepository,
    SqliteOpenFailure, SqliteOpenReservation, SqliteRepository,
};
#[cfg(not(target_arch = "wasm32"))]
pub use writer::WriterLock;

#[cfg(target_arch = "wasm32")]
pub mod wasm;
#[cfg(target_arch = "wasm32")]
pub use wasm::{WebInstallationRepository, WebObjectRepository};
