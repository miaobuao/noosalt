use resource_core::objects::{FileBodyClosureValidation, ValidatedFileBodyClosure};
use resource_core::repository::{ObjectRepository, Repository};
use resource_core::{Caller, FileReadRequest};
use resource_crypto::DomainIndexKey;
use resource_types::{FactId, ObjectId, ResourceRef};

use super::FileReadGuard;
use crate::{IntentError, ResourceSession};

/// Fresh full-body validation under one exact version's read qualification.
/// The runtime lease protects against collection until finish, cancel or drop.
/// No checkpoint can restore validation evidence or this qualification.
#[must_use = "finish or cancel the check to release its runtime lease"]
pub struct FileBodyCheck<'a> {
    guard: FileReadGuard,
    validation: FileBodyClosureValidation<'a>,
}

impl FileBodyCheck<'_> {
    pub fn target(&self) -> ResourceRef {
        self.guard.version.target()
    }

    pub fn version(&self) -> FactId {
        self.guard.version.version()
    }
}

impl<R: Repository> ResourceSession<R> {
    pub fn open_file_body_check<'a>(
        &mut self,
        objects: &mut impl ObjectRepository,
        caller: &Caller,
        request: FileReadRequest<'_>,
        index: &'a DomainIndexKey,
    ) -> Result<FileBodyCheck<'a>, IntentError> {
        let kernel = self.kernel()?;
        let target = request.target;
        let version = kernel.open_file_read(caller, request)?;
        let content = &kernel.read_file_version(&version)?.content;
        kernel.check_domain_index_key(target.domain, index)?;
        let validation = FileBodyClosureValidation::new(content.clone().into_root(), index)?;
        let guard = self.guard_file_read(objects, caller, version)?;
        Ok(FileBodyCheck { guard, validation })
    }

    /// Validate at most one actual object, with no plaintext output. `None`
    /// means traversal is complete; finish still rechecks qualification.
    /// Missing or invalid objects leave the same step available for retry.
    pub fn check_file_body(
        &self,
        objects: &impl ObjectRepository,
        caller: &Caller,
        check: &mut FileBodyCheck<'_>,
    ) -> Result<Option<ObjectId>, IntentError> {
        self.check_file_read_guard(objects, caller, &check.guard)?;
        let Some(binding) = check.validation.next_object() else {
            return Ok(None);
        };
        let object = self.read_indexed_object(objects, binding.object_id)?;
        self.check_file_read_guard(objects, caller, &check.guard)?;
        check.validation.supply(&object)?;
        Ok(Some(binding.object_id))
    }

    /// Release the lease even on failure. The result proves this body's
    /// objects were validated, not ongoing availability, durable custody,
    /// metadata completeness or permission to upload to a custodian.
    pub fn finish_file_body_check(
        &mut self,
        objects: &impl ObjectRepository,
        caller: &Caller,
        check: FileBodyCheck<'_>,
    ) -> Result<ValidatedFileBodyClosure, IntentError> {
        let result = self
            .check_file_read_guard(objects, caller, &check.guard)
            .and_then(|()| check.validation.finish().map_err(IntentError::from));
        let released = self.release_object_lease(check.guard.lease);
        result.and_then(|body| released.map(|()| body))
    }

    pub fn cancel_file_body_check(&mut self, check: FileBodyCheck<'_>) -> Result<(), IntentError> {
        self.release_object_lease(check.guard.lease)
    }
}
