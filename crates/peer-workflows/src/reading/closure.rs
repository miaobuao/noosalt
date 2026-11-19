use protocol_crypto::DomainIndexKey;
use protocol_types::seal::ResourceSealProof;
use protocol_types::{DomainControlId, FactId, ObjectId, ResourceRef};
use replica_kernel::files::SignedResourceFact;
use replica_kernel::objects::{FileBodyClosureValidation, ValidatedFileBodyClosure};
use replica_kernel::repository::{ObjectRepository, Repository};
use replica_kernel::{Caller, FileReadHandle, FileReadRequest};

use super::FileReadGuard;
use crate::{IntentError, ResourceSession};

/// Fresh full-body validation under one exact version's read qualification.
/// The runtime lease protects against collection until finish, cancel or drop.
/// No checkpoint can restore validation evidence or this qualification.
#[must_use = "finish or cancel the check to release its runtime lease"]
pub struct FileBodyCheck<'a> {
    guard: FileReadGuard,
    proofs: Vec<(DomainControlId, ResourceSealProof)>,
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

/// Fresh body inventory bound to one exact version and its signed content-fact
/// ancestry. The inventory covers only the selected version's body, not older
/// bodies. This excludes control/identity originals and recovery key material.
/// It proves neither ongoing access, continued availability nor durable custody.
///
/// ```compile_fail
/// use peer_workflows::ValidatedFileContentClosure;
/// use protocol_types::codec::WireValue;
/// fn revive(bytes: &[u8]) -> ValidatedFileContentClosure {
///     ValidatedFileContentClosure::from_canonical_bytes(bytes).unwrap()
/// }
/// ```
pub struct ValidatedFileContentClosure {
    target: ResourceRef,
    version: FactId,
    facts: Vec<SignedResourceFact>,
    body: ValidatedFileBodyClosure,
}

impl ValidatedFileContentClosure {
    pub fn target(&self) -> ResourceRef {
        self.target
    }

    pub fn version(&self) -> FactId {
        self.version
    }

    /// Selected version and ancestors, once each in canonical fact-ID order.
    pub fn facts(&self) -> &[SignedResourceFact] {
        &self.facts
    }

    pub fn body(&self) -> &ValidatedFileBodyClosure {
        &self.body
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
        let proofs = request.proofs.to_vec();
        let version = kernel.open_file_read(caller, request)?;
        let content = &kernel.read_file_version(&version)?.content;
        kernel.check_domain_index_key(target.domain, index)?;
        let validation = FileBodyClosureValidation::new(content.clone().into_root(), index)?;
        let guard = self.guard_file_read(objects, caller, version)?;
        Ok(FileBodyCheck {
            guard,
            proofs,
            validation,
        })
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
        self.finish_file_body_check_with(objects, caller, check, |_, _, _, body| Ok(body))
    }

    /// Bind the original check's validated body to its exact signed metadata
    /// ancestry. Rechecks disclosure for every source; current-version access
    /// alone cannot export old metadata. Always releases this check's lease.
    pub fn finish_file_content_check(
        &mut self,
        objects: &impl ObjectRepository,
        caller: &Caller,
        check: FileBodyCheck<'_>,
    ) -> Result<ValidatedFileContentClosure, IntentError> {
        self.finish_file_body_check_with(objects, caller, check, |session, version, _, body| {
            session.file_content_closure(version, body)
        })
    }

    pub(super) fn file_content_closure(
        &self,
        version: &FileReadHandle,
        body: ValidatedFileBodyClosure,
    ) -> Result<ValidatedFileContentClosure, IntentError> {
        let facts = self
            .kernel()?
            .read_file_version_facts(version)?
            .into_iter()
            .map(|fact| fact.original().clone())
            .collect();
        Ok(ValidatedFileContentClosure {
            target: version.target(),
            version: version.version(),
            facts,
            body,
        })
    }

    pub(super) fn finish_file_body_check_with<T>(
        &mut self,
        objects: &impl ObjectRepository,
        caller: &Caller,
        check: FileBodyCheck<'_>,
        finish: impl FnOnce(
            &Self,
            &FileReadHandle,
            &[(DomainControlId, ResourceSealProof)],
            ValidatedFileBodyClosure,
        ) -> Result<T, IntentError>,
    ) -> Result<T, IntentError> {
        let result = self
            .check_file_read_guard(objects, caller, &check.guard)
            .and_then(|()| check.validation.finish().map_err(IntentError::from))
            .and_then(|body| finish(self, &check.guard.version, &check.proofs, body));
        let released = self.release_object_lease(check.guard.lease);
        result.and_then(|body| released.map(|()| body))
    }

    pub fn cancel_file_body_check(&mut self, check: FileBodyCheck<'_>) -> Result<(), IntentError> {
        self.release_object_lease(check.guard.lease)
    }
}
