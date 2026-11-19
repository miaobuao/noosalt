use std::ops::Range;

use protocol_crypto::DomainIndexKey;
use protocol_types::{FactId, ObjectId, ResourceRef};
use replica_kernel::objects::{FileRangeFragment, FileRangeReader, ObjectError};
use replica_kernel::repository::{ObjectRepository, Repository};
use replica_kernel::{Caller, FileReadRequest};

use crate::{IntentError, ResourceSession};

mod checkpoint;
mod closure;
mod guard;
mod recovery;
pub use checkpoint::FileReadCheckpoint;
pub use closure::{FileBodyCheck, ValidatedFileContentClosure};
pub(crate) use guard::FileReadGuard;
pub use recovery::{
    FilePhaseRecoveryMaterial, ValidatedFileRecoveryClosure, ValidatedFileRecoveryMaterial,
    open_file_recovery_bundle_with_phrase,
};

/// One exact version and byte interval, guarded by current qualification and a
/// runtime collection lease. Finish, cancel or suspend explicitly; dropping it
/// schedules lease cleanup before new leases or collection. Neither completion
/// nor the lease proves availability outside the selected range, saving or backup.
///
/// ```compile_fail
/// use peer_workflows::FileReadStream;
/// fn forge<'a>() -> FileReadStream<'a> {
///     FileReadStream {
///         guard: todo!(), reader: todo!(),
///     }
/// }
/// ```
#[must_use = "finish, cancel or suspend the stream to release its runtime lease"]
pub struct FileReadStream<'a> {
    guard: FileReadGuard,
    reader: FileRangeReader<'a>,
}

impl FileReadStream<'_> {
    pub fn target(&self) -> ResourceRef {
        self.guard.version.target()
    }

    pub fn version(&self) -> FactId {
        self.guard.version.version()
    }

    pub fn range(&self) -> Range<u64> {
        self.reader.range()
    }

    pub fn position(&self) -> u64 {
        self.reader.position()
    }
}

/// A scheduler step reads at most one actual object. Only fully authenticated
/// chunks yield plaintext; manifest progress is not an empty content fragment.
#[must_use]
pub enum FileReadStep {
    Progress(ObjectId),
    Fragment(FileRangeFragment),
    Complete,
}

impl<R: Repository> ResourceSession<R> {
    pub fn open_file_range<'a>(
        &mut self,
        objects: &mut impl ObjectRepository,
        caller: &Caller,
        request: FileReadRequest<'_>,
        index: &'a DomainIndexKey,
        range: Range<u64>,
    ) -> Result<FileReadStream<'a>, IntentError> {
        let kernel = self.kernel()?;
        let target = request.target;
        let version = kernel.open_file_read(caller, request)?;
        let content = &kernel.read_file_version(&version)?.content;
        kernel.check_domain_index_key(target.domain, index)?;
        let reader = FileRangeReader::new(content.clone().into_root(), index, range)?;
        let guard = self.guard_file_read(objects, caller, version)?;
        Ok(FileReadStream { guard, reader })
    }

    /// Rechecks even completed and empty intervals. There is no per-object
    /// repository recovery, member scan, or history materialization here.
    pub fn read_file_range(
        &self,
        objects: &impl ObjectRepository,
        caller: &Caller,
        stream: &mut FileReadStream<'_>,
    ) -> Result<FileReadStep, IntentError> {
        self.check_file_read_guard(objects, caller, &stream.guard)?;
        let Some(binding) = stream.reader.next_object() else {
            if stream.reader.position() != stream.reader.range().end {
                return Err(ObjectError::IncompleteRead.into());
            }
            return Ok(FileReadStep::Complete);
        };
        let object = self.read_indexed_object(objects, binding.object_id)?;
        Ok(match stream.reader.supply(&object)? {
            Some(fragment) => FileReadStep::Fragment(fragment),
            None => FileReadStep::Progress(binding.object_id),
        })
    }

    /// Complete only this interval under its original capability, then release
    /// the lease. Cleanup errors never replace a qualification/read failure.
    pub fn finish_file_range(
        &mut self,
        objects: &impl ObjectRepository,
        caller: &Caller,
        stream: FileReadStream<'_>,
    ) -> Result<(), IntentError> {
        let result = self
            .check_file_read_guard(objects, caller, &stream.guard)
            .and_then(|()| stream.reader.finish().map_err(IntentError::from));
        let released = self.release_object_lease(stream.guard.lease);
        result.and(released)
    }

    pub fn cancel_file_range(&mut self, stream: FileReadStream<'_>) -> Result<(), IntentError> {
        self.release_object_lease(stream.guard.lease)
    }
}
