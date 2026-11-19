use protocol_crypto::{DomainIndexKey, EntropySource, ObjectKey, SealedObject};
use protocol_types::cipher::CipherKind;
use protocol_types::codec::WireValue;
use protocol_types::{CanonicalSet, ObjectWorkId};
use replica_kernel::LocalWorkHandle;
use replica_kernel::objects::{
    ObjectError, SealedManifest, open_chunk, open_manifest, seal_chunk, seal_manifest,
};
use replica_kernel::repository::{ObjectRepository, Repository};
use zeroize::Zeroizing;

use super::ResourceSession;
use crate::work::{ObjectWork, WorkContent};
use crate::{
    ChunkWorkInput, ChunkWorkPiece, IntentError, ManifestWorkInput, ManifestWorkPiece,
    ObjectWorkInput,
};

impl<R: Repository> ResourceSession<R> {
    /// Persist the exact scoped fingerprint and DEK with the original bytes.
    /// A retry checks the original context and never generates another DEK.
    pub fn stage_chunk_work(
        &mut self,
        objects: &mut impl ObjectRepository,
        handle: &LocalWorkHandle,
        id: ObjectWorkId,
        input: &ChunkWorkInput<'_>,
        entropy: &mut impl EntropySource,
    ) -> Result<ChunkWorkPiece, IntentError> {
        let subject = self.work_subject_for_stage(objects, handle)?;
        if input.target.domain != input.index.domain() {
            return Err(ObjectError::WrongDomain.into());
        }
        let request = ObjectWorkInput {
            target: input.target,
            base: input.base,
            kind: CipherKind::DataChunk,
            storage_children: CanonicalSet::new(Vec::new()),
            plaintext: input.plaintext,
        };
        if self.work.get(subject, id).is_some() {
            let work = self.load_object_work(handle, id)?;
            let WorkContent::Chunk(fingerprint) = work.content else {
                return Err(IntentError::ObjectWorkConflict);
            };
            let object = self.resolve_work_object(objects, &work)?;
            if !work.matches(&request, &object)?
                || !input.index.verify(input.plaintext, fingerprint)
            {
                return Err(IntentError::ObjectWorkConflict);
            }
            return Self::chunk_piece(&work);
        }
        let sealed = seal_chunk(input.index, input.plaintext, entropy)?;
        let content = WorkContent::Chunk(sealed.descriptor.fingerprint());
        let status = self.stage_work_record(
            ObjectWork::prepared(
                subject,
                id,
                &request,
                SealedObject {
                    object: sealed.object,
                    key: ObjectKey::from_bytes(*sealed.descriptor.key().expose_secret()),
                },
                content,
            ),
            entropy,
        )?;
        Ok(ChunkWorkPiece {
            status,
            descriptor: sealed.descriptor,
        })
    }

    /// Recover the original descriptor and verify actual bytes with this exact
    /// K_index. A work ID or retained object address is not a read capability.
    pub fn read_chunk_work(
        &self,
        objects: &mut impl ObjectRepository,
        handle: &LocalWorkHandle,
        id: ObjectWorkId,
        index: &DomainIndexKey,
    ) -> Result<ChunkWorkPiece, IntentError> {
        let work = self.load_object_work(handle, id)?;
        let object = self.resolve_work_object(objects, &work)?;
        let piece = Self::chunk_piece(&work)?;
        open_chunk(&object, &piece.descriptor, index)?;
        Ok(piece)
    }

    fn chunk_piece(work: &ObjectWork) -> Result<ChunkWorkPiece, IntentError> {
        Ok(ChunkWorkPiece {
            status: work.binding.status(work.payload.phase()),
            descriptor: work.content.chunk_descriptor(
                work.object_binding(),
                ObjectKey::from_bytes(*work.key.expose_secret()),
            )?,
        })
    }

    /// One typed node through the same work transaction, protection root and
    /// publication path as raw objects. No second object repository or ledger.
    pub fn stage_manifest_work(
        &mut self,
        objects: &mut impl ObjectRepository,
        handle: &LocalWorkHandle,
        id: ObjectWorkId,
        input: &ManifestWorkInput<'_>,
        entropy: &mut impl EntropySource,
    ) -> Result<ManifestWorkPiece, IntentError> {
        let subject = self.work_subject_for_stage(objects, handle)?;
        input.node.validate(input.target.domain, input.position)?;
        let plaintext = Zeroizing::new(input.node.to_canonical_bytes());
        let request = ObjectWorkInput {
            target: input.target,
            base: input.base,
            kind: CipherKind::ManifestBranch,
            storage_children: input.node.storage_children(),
            plaintext: &plaintext,
        };
        if self.work.get(subject, id).is_some() {
            let work = self.load_object_work(handle, id)?;
            let object = self.resolve_work_object(objects, &work)?;
            if !matches!(work.content, WorkContent::Manifest { position, .. } if position == input.position)
                || !work.matches(&request, &object)?
            {
                return Err(IntentError::ObjectWorkConflict);
            }
            return Self::manifest_piece(&work, object);
        }
        let sealed = seal_manifest(input.target.domain, input.node, input.position, entropy)?;
        let content = WorkContent::Manifest {
            height: sealed.descriptor.height(),
            length: sealed.descriptor.content_length(),
            position: input.position,
        };
        let status = self.stage_work_record(
            ObjectWork::prepared(
                subject,
                id,
                &request,
                SealedObject {
                    object: sealed.object.clone(),
                    key: ObjectKey::from_bytes(*sealed.descriptor.key().expose_secret()),
                },
                content,
            ),
            entropy,
        )?;
        Ok(ManifestWorkPiece { status, sealed })
    }

    pub fn read_manifest_work(
        &self,
        objects: &mut impl ObjectRepository,
        handle: &LocalWorkHandle,
        id: ObjectWorkId,
    ) -> Result<ManifestWorkPiece, IntentError> {
        let work = self.load_object_work(handle, id)?;
        let object = self.resolve_work_object(objects, &work)?;
        Self::manifest_piece(&work, object)
    }

    fn manifest_piece(
        work: &ObjectWork,
        object: protocol_types::cipher::CipherObjectV1,
    ) -> Result<ManifestWorkPiece, IntentError> {
        let (descriptor, position) = work.content.manifest_descriptor(
            work.object_binding(),
            ObjectKey::from_bytes(*work.key.expose_secret()),
        )?;
        open_manifest(&object, &descriptor, position)?;
        Ok(ManifestWorkPiece {
            status: work.binding.status(work.payload.phase()),
            sealed: SealedManifest { object, descriptor },
        })
    }
}
