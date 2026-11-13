//! Recoverable product workflows above the resource kernel. Encrypted operation
//! records are durable workflow data, never capabilities or file-save receipts.

mod error;
mod files;
mod import;
mod journal;
mod operation;
mod session;
mod store;
mod work;

pub use error::IntentError;
pub use files::{FileIntentService, FileOperationStage, FileOperationStatus};
pub use import::{
    FileImportAppend, FileImportInput, FileImportPhase, FileImportResult, FileImportStatus,
};
pub use session::ResourceSession;
pub use work::{
    ChunkWorkInput, ChunkWorkPiece, ManifestWorkInput, ManifestWorkPiece, ObjectWorkInput,
    ObjectWorkPhase, ObjectWorkStatus,
};
