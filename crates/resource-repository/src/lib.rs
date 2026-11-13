//! Durable opaque-record adapters. No resource or authorization decisions live
//! here. Unsupported platforms have no in-memory durability fallback.

#[cfg(unix)]
mod sqlite;
#[cfg(unix)]
pub use sqlite::SqliteRepository;
