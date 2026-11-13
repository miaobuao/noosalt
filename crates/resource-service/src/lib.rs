//! Deterministic product-service planning above the resource kernel. Operation
//! records are in memory, not durable journals, capabilities or save receipts.

mod files;

pub use files::{FileIntentService, FileOperationStage, FileOperationStatus, IntentError};
