//! Recoverable product workflows above the resource kernel. Encrypted operation
//! records are durable workflow data, never capabilities or file-save receipts.

mod error;
mod files;
mod operation;
mod store;

pub use error::IntentError;
pub use files::{FileIntentService, FileOperationStage, FileOperationStatus};
