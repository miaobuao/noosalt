use replica_kernel::repository::{ObjectRepository, Repository};
use replica_kernel::retention::ObjectLease;
use replica_kernel::{Caller, FileReadHandle, RuleError};

use crate::{IntentError, ResourceSession};

/// Shared by body workflows, never encoded in their recovery data.
pub(crate) struct FileReadGuard {
    pub version: FileReadHandle,
    pub lease: ObjectLease,
}

impl<R: Repository> ResourceSession<R> {
    pub(crate) fn guard_file_read(
        &mut self,
        objects: &mut impl ObjectRepository,
        caller: &Caller,
        version: FileReadHandle,
    ) -> Result<FileReadGuard, IntentError> {
        let kernel = self.kernel()?;
        if kernel.caller_subject(caller)? != version.subject() {
            return Err(RuleError::WrongSubject.into());
        }
        kernel.read_file_version(&version)?;
        self.check_object_repository(objects)?;
        objects.recover()?;
        let lease = self.acquire_file_lease(&version)?;
        Ok(FileReadGuard { version, lease })
    }

    pub(crate) fn check_file_read_guard(
        &self,
        objects: &impl ObjectRepository,
        caller: &Caller,
        guard: &FileReadGuard,
    ) -> Result<(), IntentError> {
        let kernel = self.kernel()?;
        if kernel.caller_subject(caller)? != guard.version.subject() {
            return Err(RuleError::WrongSubject.into());
        }
        kernel.read_file_version(&guard.version)?;
        self.check_object_repository(objects)?;
        self.retention()?.check_lease(&guard.lease)?;
        Ok(())
    }
}
