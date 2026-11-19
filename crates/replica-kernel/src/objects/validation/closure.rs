use std::sync::Arc;

use protocol_crypto::{DomainIndexKey, ObjectBinding};
use protocol_types::cipher::CipherObjectV1;
use protocol_types::{CanonicalSet, ObjectId};

use super::{FileBodyValidation, ManifestDescriptor, ObjectError, ValidatedFileBody};

/// Fresh body validation with an exact inventory of the supplied objects.
/// Uses the original walker and context checks; ordinary validation pays no
/// inventory cost. No checkpoint can restore this validation provenance.
pub struct FileBodyClosureValidation<'a> {
    validation: FileBodyValidation<'a>,
    objects: Vec<ObjectId>,
}

impl<'a> FileBodyClosureValidation<'a> {
    pub fn new(
        root: impl Into<Arc<ManifestDescriptor>>,
        index: &'a DomainIndexKey,
    ) -> Result<Self, ObjectError> {
        Ok(Self {
            validation: FileBodyValidation::new(root, index)?,
            objects: Vec::new(),
        })
    }

    pub fn next_object(&mut self) -> Option<ObjectBinding> {
        self.validation.next_object()
    }

    pub fn supply(&mut self, object: &CipherObjectV1) -> Result<(), ObjectError> {
        // Reuse the expected ID after validation, without hashing the object
        // again or using raw-ID deduplication to bypass a private context.
        let id = self.validation.traversal.supply_object(object)?;
        self.objects.push(id);
        Ok(())
    }

    pub fn finish(self) -> Result<ValidatedFileBodyClosure, ObjectError> {
        let body = self.validation.finish()?;
        Ok(ValidatedFileBodyClosure {
            body,
            objects: CanonicalSet::new(self.objects),
        })
    }
}

/// Exact body-object inventory from fresh full validation. The root and every
/// reachable private descriptor passed against actual bytes. This excludes
/// metadata, controls, identities and recovery keys; it is neither a complete
/// recovery package nor evidence of continued availability or durable custody.
///
/// ```compile_fail
/// use replica_kernel::objects::ValidatedFileBodyClosure;
/// use protocol_types::codec::WireValue;
/// fn revive(bytes: &[u8]) -> ValidatedFileBodyClosure {
///     ValidatedFileBodyClosure::from_canonical_bytes(bytes).unwrap()
/// }
/// ```
pub struct ValidatedFileBodyClosure {
    body: ValidatedFileBody,
    objects: CanonicalSet<ObjectId>,
}

impl ValidatedFileBodyClosure {
    pub fn body(&self) -> &ValidatedFileBody {
        &self.body
    }

    pub fn objects(&self) -> &CanonicalSet<ObjectId> {
        &self.objects
    }

    pub fn into_body(self) -> ValidatedFileBody {
        self.body
    }
}
