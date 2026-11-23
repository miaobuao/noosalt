//! Consolidated peer-workflows SQLite durable persistence suite.

#![cfg(unix)]

#[allow(
    dead_code,
    reason = "shared test fixture or helper included across multiple integration tests"
)]
#[cfg(target_os = "linux")]
#[path = "support/cases.rs"]
mod cases;
mod support;

#[cfg(target_os = "linux")]
#[path = "collection_sqlite.rs"]
mod collection_sqlite;
#[path = "control_sqlite.rs"]
mod control_sqlite;
#[cfg(target_os = "linux")]
#[path = "file_import_sqlite.rs"]
mod file_import_sqlite;
#[cfg(target_os = "linux")]
#[path = "work_sqlite.rs"]
mod work_sqlite;
