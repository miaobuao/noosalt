use std::sync::Arc;

use protocol_crypto::DomainIndexKey;
use protocol_types::local::RecordRevision;
use protocol_types::{FileImportId, ObjectId, ResourceRef};
use replica_kernel::objects::ManifestDescriptor;

use crate::FileImportOrigin;
use crate::reading::FileReadGuard;

mod index;
mod progress;
pub(crate) use index::EditIndex;
pub(crate) use progress::{EditBinding, FileEdit, PendingInput, same_root};

/// Progress over a fixed, already preserved replacement input. Incorporated
/// bytes include the rewritten original seams, not only the replacement.
/// A constructed root is not full body validity, a save receipt or a backup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileEditStatus {
    pub id: FileImportId,
    pub target: ResourceRef,
    pub origin: FileImportOrigin,
    pub input_length: u64,
    pub consumed_input: u64,
    pub incorporated: u64,
    pub pieces: u64,
    pub root: Option<ObjectId>,
    pub revision: RecordRevision,
}

/// Runtime qualification only. Progress lives in the encrypted repository;
/// reopening requalifies the original version, never a newer default. Cancel
/// or finish explicitly to release the lease. Dropping schedules runtime cleanup
/// before new leases or collection; durable input/baseline protection survives.
#[must_use = "finish or cancel the assembly to release its runtime lease"]
pub struct FileEditAssembly {
    pub(crate) id: FileImportId,
    pub(crate) guard: FileReadGuard,
}

impl FileEditAssembly {
    pub fn id(&self) -> FileImportId {
        self.id
    }
}

/// Private final construction context. Untouched bodies still require the
/// separate body validator and the existing shared metadata commit workflow.
pub struct FileEditResult {
    pub status: FileEditStatus,
    pub index: DomainIndexKey,
    pub root: Arc<ManifestDescriptor>,
}
