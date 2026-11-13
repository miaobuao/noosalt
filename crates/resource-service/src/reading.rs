use std::ops::Range;

use resource_core::objects::{FileRangeFragment, FileRangeReader, ObjectError};
use resource_core::repository::{ObjectRepository, Repository};
use resource_core::retention::ObjectLease;
use resource_core::{Caller, FileReadHandle, RuleError, Subject};
use resource_crypto::DomainIndexKey;
use resource_types::{FactId, ObjectId, ResourceRef};

use crate::{IntentError, ResourceSession};

/// One exact version and byte interval, guarded by current qualification and a
/// runtime collection lease. Close or cancel explicitly; dropping the stream
/// retains its lease until session recovery. Neither completion nor the lease
/// proves availability outside the selected range, durable saving or backup.
///
/// ```compile_fail
/// use resource_service::FileReadStream;
/// fn forge<'a>() -> FileReadStream<'a> {
///     FileReadStream {
///         subject: todo!(), version: todo!(), reader: todo!(), lease: todo!(),
///     }
/// }
/// ```
#[must_use = "finish or cancel the stream to release its runtime lease"]
pub struct FileReadStream<'a> {
    subject: Subject,
    version: FileReadHandle,
    reader: FileRangeReader<'a>,
    lease: ObjectLease,
}

impl FileReadStream<'_> {
    pub fn target(&self) -> ResourceRef {
        self.version.target()
    }

    pub fn version(&self) -> FactId {
        self.version.version()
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
        target: ResourceRef,
        version: FactId,
        index: &'a DomainIndexKey,
        range: Range<u64>,
    ) -> Result<FileReadStream<'a>, IntentError> {
        let kernel = self.kernel()?;
        let version = kernel.open_file_read(caller, target, version)?;
        let content = &kernel.read_file_version(&version)?.content;
        let reader = FileRangeReader::new(content.clone().into_root(), index, range)?;
        self.check_object_repository(objects)?;
        objects.recover()?;
        let lease = self.acquire_file_lease(&version)?;
        Ok(FileReadStream {
            subject: caller.subject(),
            version,
            reader,
            lease,
        })
    }

    /// Rechecks even completed and empty intervals. There is no per-object
    /// repository recovery, member scan, or history materialization here.
    pub fn read_file_range(
        &self,
        objects: &impl ObjectRepository,
        caller: &Caller,
        stream: &mut FileReadStream<'_>,
    ) -> Result<FileReadStep, IntentError> {
        self.check_file_read(objects, caller, stream)?;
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
            .check_file_read(objects, caller, &stream)
            .and_then(|()| stream.reader.finish().map_err(IntentError::from));
        let released = self.release_object_lease(stream.lease);
        result.and(released)
    }

    pub fn cancel_file_range(&mut self, stream: FileReadStream<'_>) -> Result<(), IntentError> {
        self.release_object_lease(stream.lease)
    }

    fn check_file_read(
        &self,
        objects: &impl ObjectRepository,
        caller: &Caller,
        stream: &FileReadStream<'_>,
    ) -> Result<(), IntentError> {
        let kernel = self.kernel()?;
        if kernel.caller_subject(caller)? != stream.subject {
            return Err(RuleError::WrongSubject.into());
        }
        kernel.read_file_version(&stream.version)?;
        self.check_object_repository(objects)?;
        self.retention()?.check_lease(&stream.lease)?;
        Ok(())
    }
}
