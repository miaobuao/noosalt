use resource_core::files::ResourceMetadata;
use resource_core::objects::FileBodyValidation;
use resource_core::repository::{ObjectRepository, Repository};
use resource_core::retention::{ObjectLease, ObjectState, RetentionError};
use resource_core::{Caller, PreparedAdmission, RuleError, Subject};
use resource_crypto::{DomainIndexKey, EntropySource};
use resource_types::{ObjectId, OperationId};

use crate::{FileIntentService, FileOperationStatus, IntentError, ResourceSession};

/// Runtime-only qualification and collection guard for one exact fixed fact.
/// Finish or explicitly cancel it to release the runtime lease; dropping it
/// retains that lease until session recovery. It is not a persistent save receipt.
///
/// ```compile_fail
/// use resource_service::FileCommitValidation;
/// fn forge<'a>() -> FileCommitValidation<'a> {
///     FileCommitValidation {
///         operation: todo!(), subject: todo!(), prepared: todo!(),
///         body: todo!(), lease: todo!(),
///     }
/// }
/// ```
#[must_use = "commit or cancel the validation to release its runtime lease"]
pub struct FileCommitValidation<'a> {
    operation: OperationId,
    subject: Subject,
    prepared: PreparedAdmission,
    body: FileBodyValidation<'a>,
    lease: ObjectLease,
}

impl FileIntentService {
    /// Pin the indexed closure before the first actual-object read. Missing
    /// descendants may still be fetched through their authorized ingress path.
    pub fn begin_file_commit<'a>(
        &self,
        session: &mut ResourceSession<impl Repository>,
        objects: &mut impl ObjectRepository,
        caller: &Caller,
        operation: OperationId,
        prepared: PreparedAdmission,
        index: &'a DomainIndexKey,
    ) -> Result<FileCommitValidation<'a>, IntentError> {
        let (fixed, _) = self.load(session, caller, operation)?;
        let kernel = session.kernel()?;
        let subject = kernel.caller_subject(caller)?;
        kernel.check_prepared_admission(&prepared)?;
        if fixed.fact.as_ref() != Some(&prepared.fact().body) {
            return Err(IntentError::InvalidOperation);
        }
        let ResourceMetadata::File(version) = &prepared.fact().body.metadata else {
            return Err(RuleError::WrongResourceKind.into());
        };
        let body = FileBodyValidation::new(version.content.clone().into_root(), index)?;
        session.check_object_repository(objects)?;
        objects.recover()?;
        let lease = session.acquire_prepared_file_lease(&prepared)?;
        Ok(FileCommitValidation {
            operation,
            subject,
            prepared,
            body,
            lease,
        })
    }

    /// At most one object per call, with no plaintext output. Qualification
    /// and the live lease are rechecked even when validation is already done.
    pub fn advance_file_commit(
        &self,
        session: &ResourceSession<impl Repository>,
        objects: &impl ObjectRepository,
        caller: &Caller,
        validation: &mut FileCommitValidation<'_>,
    ) -> Result<Option<ObjectId>, IntentError> {
        Self::check_file_commit(session, objects, caller, validation)?;
        let Some(binding) = validation.body.next_object() else {
            return Ok(None);
        };
        match session.retention()?.object_state(binding.object_id) {
            ObjectState::Missing => {
                return Err(RetentionError::MissingObject(binding.object_id).into());
            }
            ObjectState::Deleting => {
                return Err(RetentionError::ObjectDeleting(binding.object_id).into());
            }
            ObjectState::Present => {}
        }
        let object = objects
            .read(binding.object_id)?
            .ok_or(IntentError::MissingFileObject(binding.object_id))?;
        validation.body.supply(&object)?;
        Ok(Some(binding.object_id))
    }

    /// Reuse the original atomic metadata/result transaction only after the
    /// actual body passes under its lease. The result remains MetadataCommitted,
    /// not a platform-key, current-availability, outbox or backup receipt.
    pub fn commit_validated_file(
        &self,
        session: &mut ResourceSession<impl Repository>,
        objects: &mut impl ObjectRepository,
        caller: &Caller,
        validation: FileCommitValidation<'_>,
        entropy: &mut impl EntropySource,
    ) -> Result<FileOperationStatus, IntentError> {
        let checked = Self::check_file_commit(session, objects, caller, &validation);
        let FileCommitValidation {
            operation,
            prepared,
            body,
            lease,
            ..
        } = validation;
        let result = (|| {
            checked?;
            objects.recover()?;
            let _body = body.finish()?;
            self.commit(session, caller, operation, prepared, entropy)
        })();
        // An uncertain metadata transaction keeps the session closed. Recovery
        // discards its old lease instance; never replace the original error.
        let released = session.release_object_lease(lease);
        result.and_then(|status| {
            released?;
            Ok(status)
        })
    }

    pub fn cancel_file_commit(
        &self,
        session: &mut ResourceSession<impl Repository>,
        validation: FileCommitValidation<'_>,
    ) -> Result<(), IntentError> {
        session.release_object_lease(validation.lease)
    }

    fn check_file_commit(
        session: &ResourceSession<impl Repository>,
        objects: &impl ObjectRepository,
        caller: &Caller,
        validation: &FileCommitValidation<'_>,
    ) -> Result<(), IntentError> {
        let kernel = session.kernel()?;
        if kernel.caller_subject(caller)? != validation.subject {
            return Err(RuleError::WrongSubject.into());
        }
        kernel.check_prepared_admission(&validation.prepared)?;
        session.check_object_repository(objects)?;
        session.retention()?.check_lease(&validation.lease)?;
        Ok(())
    }
}
