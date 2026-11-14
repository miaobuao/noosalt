//! Durable opaque-record adapters. No resource or authorization decisions live
//! here. Unsupported platforms have no in-memory durability fallback.

#[cfg(unix)]
mod sqlite;
#[cfg(unix)]
mod writer;
#[cfg(unix)]
pub use sqlite::{
    SqliteCreateFailure, SqliteCreateReservation, SqliteInstallation, SqliteInstallationRepository,
    SqliteOpenFailure, SqliteOpenReservation, SqliteRepository,
};
#[cfg(unix)]
pub use writer::WriterLock;

#[cfg(target_os = "linux")]
mod objects;
#[cfg(target_os = "linux")]
pub use objects::FileObjectRepository;
