use protocol_crypto::{DomainIndexKey, EntropySource};
use protocol_types::OperationId;
use replica_kernel::SignedGrantV1;
use replica_kernel::repository::{ObjectRepository, Repository};
use replica_kernel::{Caller, LocalWorkHandle};

use crate::{
    FileContentRef, FileEditAssembly, FileImportOrigin, FileIntentService, FileOperationStatus,
    FileWriteIntent, IntentError, ResourceSession,
};

/// The existing operation status and private index needed by its body
/// validator. Submission is not editing qualification, body validity or saving.
pub struct FileEditSubmission {
    pub operation: FileOperationStatus,
    pub index: DomainIndexKey,
}

impl FileIntentService {
    /// Bind authenticated durable construction to its original editing base.
    /// The operation ID is recoverable from the import directory; a retry
    /// reuses the same intent, never the newest base or another metadata path.
    /// This consumes the runtime assembly even on failure, not its saved work.
    pub fn submit_file_edit(
        &mut self,
        session: &mut ResourceSession<impl Repository>,
        objects: &impl ObjectRepository,
        caller: &Caller,
        handle: &LocalWorkHandle,
        assembly: FileEditAssembly,
        entropy: &mut impl EntropySource,
    ) -> Result<FileEditSubmission, IntentError> {
        self.submit_file_edit_with_grant(session, objects, caller, handle, assembly, None, entropy)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn submit_file_edit_with_grant(
        &mut self,
        session: &mut ResourceSession<impl Repository>,
        objects: &impl ObjectRepository,
        caller: &Caller,
        handle: &LocalWorkHandle,
        assembly: FileEditAssembly,
        write_grant: Option<Box<SignedGrantV1>>,
        entropy: &mut impl EntropySource,
    ) -> Result<FileEditSubmission, IntentError> {
        let id = OperationId::for_file_edit(assembly.id());
        let result = session.finish_file_edit(objects, caller, handle, assembly)?;
        let FileImportOrigin::ByteRange { base, .. } = result.status.origin else {
            return Err(IntentError::InvalidFileEdit);
        };
        let intent = FileWriteIntent::Save {
            target: result.status.target,
            base,
            content: FileContentRef::new(result.root)?,
        };
        let operation =
            self.submit_with_grant(session, caller, id, intent, write_grant, entropy)?;
        Ok(FileEditSubmission {
            operation,
            index: result.index,
        })
    }
}
