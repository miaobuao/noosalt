use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::{EncryptedLocalRecordV1, LocalRecordPurpose};
use protocol_types::{CanonicalSet, ResourceKind, RetentionRootId};
use replica_kernel::files::{ResourceMetadata, SignedResourceFact};
use replica_kernel::objects::BodyValidationCheckpoint;
use replica_kernel::retention::{ProtectionReason, ProtectionRoot, Retention};

use super::*;
use crate::FileContentRef;

const LOCATOR: &[u8] = b"file-commit-checkpoint-v1";

/// Opaque installation-bound validation progress. Replay is allowed; it is
/// neither a latest revision, actual availability proof nor a save receipt.
/// A host must persist the returned ciphertext itself to keep this snapshot.
pub struct FileCommitCheckpoint {
    protected: EncryptedLocalRecordV1,
}

impl WireValue for FileCommitCheckpoint {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        SchemaVersion.encode(encoder);
        self.protected.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        SchemaVersion::decode(decoder)?;
        Ok(Self {
            protected: EncryptedLocalRecordV1::decode(decoder)?,
        })
    }
}

struct CommitProgress {
    operation: OperationId,
    subject: Subject,
    fact: SignedResourceFact,
    body: BodyValidationCheckpoint,
}

impl CommitProgress {
    fn protection(&self) -> ProtectionRoot {
        ProtectionRoot {
            id: RetentionRootId::for_file_commit(
                self.subject.user,
                self.subject.device,
                self.operation,
            ),
            reason: ProtectionReason::UnfinishedOperation,
            objects: CanonicalSet::new(vec![self.body.source().binding().object_id]),
        }
    }

    fn has_protection(&self, retention: &Retention) -> Result<bool, IntentError> {
        let expected = self.protection();
        let Some(protection) = retention.protection_root(expected.id) else {
            return Ok(false);
        };
        if protection.objects != expected.objects
            || !matches!(
                protection.reason,
                ProtectionReason::UnfinishedOperation | ProtectionReason::LocalOriginal
            )
        {
            return Err(IntentError::InvalidFileCommitCheckpoint);
        }
        Ok(true)
    }
}

impl WireValue for CommitProgress {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.operation.encode(encoder);
        self.subject.encode(encoder);
        self.fact.encode(encoder);
        self.body.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let progress = Self {
            operation: OperationId::decode(decoder)?,
            subject: Subject::decode(decoder)?,
            fact: SignedResourceFact::decode(decoder)?,
            body: BodyValidationCheckpoint::decode(decoder)?,
        };
        let context = &progress.fact.encrypted.header.context;
        if context.kind != ResourceKind::File
            || progress.subject != context.author.subject
            || progress.body.source().binding().domain_id != context.domain
        {
            return Err(DecodeError::InvalidValue);
        }
        Ok(progress)
    }
}

impl FileIntentService {
    /// Keep the fixed root durably protected before releasing the old lease.
    /// Neither sealing nor protection writes a completed operation; a failure
    /// consumes the runtime validation but preserves the original error/work.
    /// Snapshot size follows unique checked contexts; hosts choose IO batches,
    /// rather than persisting the growing context set after every object.
    pub fn suspend_file_commit(
        &self,
        session: &mut ResourceSession<impl Repository>,
        objects: &impl ObjectRepository,
        caller: &Caller,
        validation: FileCommitValidation<'_>,
        entropy: &mut impl EntropySource,
    ) -> Result<FileCommitCheckpoint, IntentError> {
        let checked = Self::check_file_commit(session, objects, caller, &validation);
        let FileCommitValidation {
            operation,
            subject,
            prepared,
            body,
            lease,
        } = validation;
        let result = (|| {
            checked?;
            let progress = CommitProgress {
                operation,
                subject,
                fact: prepared.fact().original().clone(),
                body: body.into_checkpoint(),
            };
            if !progress.has_protection(session.retention()?)? {
                session.protect_objects(progress.protection(), entropy)?;
            }
            let protected = session.parts()?.1.protect_snapshot(
                LocalRecordPurpose::FileCommitCheckpoint,
                LOCATOR,
                &progress,
                entropy,
            )?;
            Ok(FileCommitCheckpoint { protected })
        })();
        let released = session.release_object_lease(lease);
        result.and_then(|result| released.map(|()| result))
    }

    /// Authenticate ancestry/progress, then reauthorize the exact signed fact
    /// from the original operation. Protection must survive the interruption;
    /// no body IO or old capability is used to reestablish the new lease.
    pub fn resume_file_commit<'a>(
        &self,
        session: &mut ResourceSession<impl Repository>,
        objects: &mut impl ObjectRepository,
        caller: &Caller,
        checkpoint: FileCommitCheckpoint,
        index: &'a DomainIndexKey,
    ) -> Result<FileCommitValidation<'a>, IntentError> {
        let (kernel, store) = session.parts()?;
        let subject = kernel.caller_subject(caller)?;
        let progress: CommitProgress = store.open_snapshot(
            LocalRecordPurpose::FileCommitCheckpoint,
            LOCATOR,
            &checkpoint.protected,
        )?;
        if progress.subject != subject {
            return Err(RuleError::WrongSubject.into());
        }
        let prepared = self.reauthorize(session, caller, progress.operation)?;
        let ResourceMetadata::File(version) = &prepared.fact().body().metadata else {
            return Err(IntentError::InvalidFileCommitCheckpoint);
        };
        let supplied = FileContentRef::new(std::sync::Arc::clone(progress.body.source()))
            .map_err(|_| IntentError::InvalidFileCommitCheckpoint)?;
        if prepared.fact().original() != &progress.fact || version.content != supplied {
            return Err(IntentError::InvalidFileCommitCheckpoint);
        }
        if !progress.has_protection(session.retention()?)? {
            return Err(IntentError::InvalidFileCommitCheckpoint);
        }
        kernel.check_domain_index_key(prepared.fact().body().domain, index)?;
        let body = FileBodyTraversal::resume(progress.body, index)?;
        session.check_object_repository(objects)?;
        objects.recover()?;
        let lease = session.acquire_prepared_file_lease(&prepared)?;
        Ok(FileCommitValidation {
            operation: progress.operation,
            subject,
            prepared,
            body,
            lease,
        })
    }
}

#[cfg(test)]
mod tests;
