use protocol_crypto::{DomainIndexKey, EntropySource};
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use protocol_types::local::{EncryptedLocalRecordV1, LocalRecordPurpose};
use protocol_types::seal::ResourceSealProof;
use protocol_types::{DomainControlId, FactId, ResourceRef};
use replica_kernel::objects::{FileRangeReader, RangeReadCheckpoint};
use replica_kernel::repository::{ObjectRepository, Repository};
use replica_kernel::{Caller, FileReadRequest, RuleError, Subject};

use super::FileReadStream;
use crate::{FileContentRef, IntentError, ResourceSession};

const LOCATOR: &[u8] = b"file-read-checkpoint-v1";

/// Opaque installation-bound private progress. Resume authenticates this blob
/// before accepting its frontier, then rechecks current qualification. It is
/// replayable data, not authority, delivery proof or durable checkpoint storage.
pub struct FileReadCheckpoint {
    protected: EncryptedLocalRecordV1,
}

impl WireValue for FileReadCheckpoint {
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

struct ReadProgress {
    subject: Subject,
    target: ResourceRef,
    version: FactId,
    reader: RangeReadCheckpoint,
}

impl WireValue for ReadProgress {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        SchemaVersion.encode(encoder);
        self.subject.encode(encoder);
        self.target.encode(encoder);
        self.version.encode(encoder);
        self.reader.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        SchemaVersion::decode(decoder)?;
        let checkpoint = Self {
            subject: Subject::decode(decoder)?,
            target: ResourceRef::decode(decoder)?,
            version: FactId::decode(decoder)?,
            reader: RangeReadCheckpoint::decode(decoder)?,
        };
        if checkpoint.target.domain != checkpoint.reader.source().binding().domain_id {
            return Err(DecodeError::InvalidValue);
        }
        Ok(checkpoint)
    }
}

impl<R: Repository> ResourceSession<R> {
    /// Check before sealing private progress, then release the old lease even
    /// on failure. Failure consumes the stream too; this saves no durable state.
    pub fn suspend_file_range(
        &mut self,
        objects: &impl ObjectRepository,
        caller: &Caller,
        stream: FileReadStream<'_>,
        entropy: &mut impl EntropySource,
    ) -> Result<FileReadCheckpoint, IntentError> {
        let checked = self.check_file_read_guard(objects, caller, &stream.guard);
        let FileReadStream { guard, reader } = stream;
        let released = self.release_object_lease(guard.lease);
        checked.and(released)?;
        let progress = ReadProgress {
            subject: guard.version.subject(),
            target: guard.version.target(),
            version: guard.version.version(),
            reader: reader.into_checkpoint(),
        };
        Ok(FileReadCheckpoint {
            protected: self.parts()?.1.protect_snapshot(
                LocalRecordPurpose::FileReadCheckpoint,
                LOCATOR,
                &progress,
                entropy,
            )?,
        })
    }

    /// Requalify the exact original version, including its full private root
    /// context, before any object IO or lease. Never select a newer default.
    pub fn resume_file_range<'a>(
        &mut self,
        objects: &mut impl ObjectRepository,
        caller: &Caller,
        checkpoint: FileReadCheckpoint,
        proofs: &[(DomainControlId, ResourceSealProof)],
        index: &'a DomainIndexKey,
    ) -> Result<FileReadStream<'a>, IntentError> {
        let (kernel, store) = self.parts()?;
        let subject = kernel.caller_subject(caller)?;
        let progress: ReadProgress = store.open_snapshot(
            LocalRecordPurpose::FileReadCheckpoint,
            LOCATOR,
            &checkpoint.protected,
        )?;
        if subject != progress.subject {
            return Err(RuleError::WrongSubject.into());
        }
        let version = kernel.open_file_read(
            caller,
            FileReadRequest {
                target: progress.target,
                version: progress.version,
                proofs,
            },
        )?;
        let expected = &kernel.read_file_version(&version)?.content;
        let supplied = FileContentRef::new(std::sync::Arc::clone(progress.reader.source()))?;
        if *expected != supplied {
            return Err(IntentError::InvalidFileReadCheckpoint);
        }
        kernel.check_domain_index_key(progress.target.domain, index)?;
        let reader = FileRangeReader::resume(progress.reader, index)?;
        let guard = self.guard_file_read(objects, caller, version)?;
        Ok(FileReadStream { guard, reader })
    }
}

#[cfg(test)]
mod tests;
