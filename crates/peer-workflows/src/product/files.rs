use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::Arc;

use protocol_crypto::{DomainIndexKey, EntropySource};
use protocol_types::cipher::CipherObjectV1;
use protocol_types::local::{LocalRecordPurpose, RecordRevision};
use protocol_types::seal::HistorySealIndex;
use protocol_types::{
    AccessDomainId, CanonicalSet, EntryId, EntryName, FactId, FileImportId, FileVersionId,
    IntentNonce, OperationId, ProtocolProfileId, ResourceId, ResourceKind, ResourceRef,
    ResourceWritePolicy, UserId,
};
use replica_kernel::authority::Role;
use replica_kernel::files::{FileContentRef, LogFact, ResourceMetadata};
use replica_kernel::objects::{
    FileChunker, FileRangeReader, ManifestBuilder, ManifestDescriptor, ObjectError, seal_chunk,
    seal_manifest,
};
use replica_kernel::repository::{
    ConcurrentObjectReader, InstallationRepository, ObjectRepository, Repository,
};
use replica_kernel::retention::{ObjectLease, RetentionError};
use replica_kernel::{Caller, FileReadRequest, LocalWorkHandle, RuleError, Subject};

use crate::directories::{DirectoryOperation, DirectoryWriteIntent};
use crate::operation::FileOperation;
use crate::{
    DirectoryIntentService, FileImportAppend, FileImportInput, FileImportOrigin, FileImportPhase,
    FileImportResult, FileImportStatus, FileIntentService, FileOperationStage, FileProtectionPhase,
    FileReadStep, FileWriteIntent, IntentError, ResourceSession,
};

use super::domains::{
    ensure_domain_and_phase_ready, ensure_domain_created, seal_domain_with_nonce,
};
use super::workflow::{ProductOperation, ProductWorkflowState, ShareFileWorkflow};
use super::{Host, ProductError, random};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileSaveReceipt {
    pub operation: OperationId,
    pub target: ResourceRef,
    pub version: FileVersionId,
    pub total_length: u64,
    pub protection: FileProtectionPhase,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileReadResult {
    pub target: ResourceRef,
    pub version: FileVersionId,
    pub total_length: u64,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileHistoryEntry {
    pub version: FileVersionId,
    pub author: Subject,
    pub total_length: u64,
    pub parents: CanonicalSet<FactId>,
    pub adopted_from: Option<FactId>,
}

pub type BatchFileMetaEntry = (ResourceRef, Option<(u64, FileVersionId)>);

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileHistoryListing {
    pub target: ResourceRef,
    pub current: Option<FileVersionId>,
    pub versions: Vec<FileHistoryEntry>,
}

/// Pre-sealed whole-file ciphertext chunks and root manifest produced outside
/// the session writer lock so heavy chunking and AEAD encryption never stall
/// concurrent readers or sync tasks. Bound to both the `DomainIndexKey`
/// commitment and plaintext digest so mismatched keys or payloads fail closed.
pub struct SealedWholeFile {
    domain: AccessDomainId,
    index_commitment: protocol_types::envelope::DomainIndexCommitment,
    length: u64,
    plaintext_digest: [u8; 32],
    root: ManifestDescriptor,
    objects: Vec<CipherObjectV1>,
}

/// Seal a whole file's bytes into content-addressed encrypted chunks and
/// manifest tree using `index` without borrowing any session or repository lock.
pub fn seal_whole_file(
    domain: AccessDomainId,
    index: &DomainIndexKey,
    bytes: &[u8],
    entropy: &mut impl EntropySource,
) -> Result<SealedWholeFile, ProductError> {
    if index.domain() != domain {
        return Err(ProductError::Crypto(
            protocol_crypto::CryptoError::DomainMismatch,
        ));
    }
    let (root, objects) = seal_whole_file_in_memory(domain, index, bytes, entropy)?;
    Ok(SealedWholeFile {
        domain,
        index_commitment: index.commitment(),
        length: bytes.len() as u64,
        plaintext_digest: *blake3::hash(bytes).as_bytes(),
        root,
        objects,
    })
}

/// Qualified, lease-protected file read plan that can stream and decrypt
/// immutable ciphertext objects via a `ConcurrentObjectReader` outside the
/// session writer lock before rechecking read qualification on completion.
pub struct LeasedFileReadPlan {
    pub target: ResourceRef,
    pub version: FileVersionId,
    pub total_length: u64,
    pub range: Range<u64>,
    root: Arc<ManifestDescriptor>,
    index: DomainIndexKey,
    lease: ObjectLease,
}

/// Qualified leased read plan paired with its lock-free object reader.
pub type LeasedFileRead = (LeasedFileReadPlan, Box<dyn ConcurrentObjectReader + Send>);

/// Execute a leased file read plan against an immutable `ConcurrentObjectReader`
/// completely outside any session or runtime mutex.
pub fn execute_leased_file_read(
    plan: &LeasedFileReadPlan,
    reader: &dyn ConcurrentObjectReader,
) -> Result<Vec<u8>, ProductError> {
    let capacity = usize::try_from(plan.range.end.saturating_sub(plan.range.start))
        .map_err(|_| ProductError::InvalidInput)?;
    let mut range_reader =
        FileRangeReader::new(Arc::clone(&plan.root), &plan.index, plan.range.clone())?;
    let mut out = Vec::with_capacity(capacity);
    while let Some(binding) = range_reader.next_object() {
        let object = reader
            .read(binding.object_id)?
            .ok_or(IntentError::MissingFileObject(binding.object_id))?;
        if let Some(fragment) = range_reader.supply(&object)? {
            out.extend_from_slice(fragment.as_bytes());
        }
    }
    if range_reader.position() != range_reader.range().end {
        return Err(ObjectError::IncompleteRead.into());
    }
    range_reader.finish()?;
    Ok(out)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct GcReport {
    /// Previously marked `Deleting` objects finished on resume.
    pub resumed_objects: usize,
    /// Newly collected unprotected objects removed in this cycle.
    pub reclaimed_objects: usize,
    /// Aggregate plaintext bytes represented by newly reclaimed objects.
    pub reclaimed_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShareFileReceipt {
    pub operation: OperationId,
    pub target: ResourceRef,
    pub version: FileVersionId,
    pub mounted_entry: Option<(EntryId, FactId)>,
}

impl<R: InstallationRepository, O: ObjectRepository> Host<R, O> {
    pub fn begin_file_import(
        &mut self,
        import: FileImportId,
        target: ResourceRef,
        origin: FileImportOrigin,
        entropy: &mut impl EntropySource,
    ) -> Result<FileImportStatus, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let work = session.kernel()?.open_local_work(caller)?;
            let handle = session
                .kernel()?
                .open_domain_index_handle(caller, target.domain)?;
            let index = session.load_domain_index_key(caller, &handle)?;
            Ok(session.begin_file_import(
                &work,
                import,
                &FileImportInput {
                    target,
                    origin,
                    index: &index,
                },
                entropy,
            )?)
        })
    }

    pub fn feed_file_import_step(
        &mut self,
        import: FileImportId,
        offset: u64,
        bytes: &[u8],
        entropy: &mut impl EntropySource,
    ) -> Result<FileImportAppend, ProductError> {
        self.with_session_and_objects(|session, objects, caller| {
            let work = session.kernel()?.open_local_work(caller)?;
            let mut status = session.file_import_status(&work, import)?;
            if status.ready {
                session.advance_file_import(objects, &work, import, entropy)?;
                status = session.file_import_status(&work, import)?;
                if status.ready {
                    return Ok(FileImportAppend {
                        accepted: 0,
                        status,
                    });
                }
            }
            Ok(session.append_file_import(&work, import, offset, bytes, entropy)?)
        })
    }

    pub fn advance_file_import_step(
        &mut self,
        import: FileImportId,
        entropy: &mut impl EntropySource,
    ) -> Result<Option<FileImportStatus>, ProductError> {
        self.with_session_and_objects(|session, objects, caller| {
            let work = session.kernel()?.open_local_work(caller)?;
            Ok(session.advance_file_import(objects, &work, import, entropy)?)
        })
    }

    pub fn commit_imported_file(
        &mut self,
        import: FileImportId,
        profile: Option<ProtocolProfileId>,
        base: Option<FileVersionId>,
        entropy: &mut impl EntropySource,
    ) -> Result<FileSaveReceipt, ProductError> {
        self.with_services(|session, objects, caller, files, _| {
            let work = session.kernel()?.open_local_work(caller)?;
            let status = session.file_import_status(&work, import)?;
            if status.phase == FileImportPhase::Receiving {
                session.finish_file_import(&work, import, entropy)?;
            }
            while session
                .advance_file_import(objects, &work, import, entropy)?
                .is_some()
            {}
            let result = session.read_file_import_result(objects, &work, import)?;
            let content = FileContentRef::new(Arc::new(result.root))?;
            let intent = match (profile, base, result.status.origin) {
                (Some(profile), None, FileImportOrigin::Whole { base: None }) => {
                    FileWriteIntent::Create {
                        target: result.status.target,
                        profile,
                        content,
                        write_policy: ResourceWritePolicy::DomainEditors,
                    }
                }
                (
                    None,
                    base,
                    FileImportOrigin::Whole {
                        base: Some(origin_base),
                    },
                ) if base.is_none_or(|b| b == origin_base) => FileWriteIntent::Save {
                    target: result.status.target,
                    base: origin_base,
                    content,
                },
                (None, base, FileImportOrigin::WholeMerge { parents })
                    if base.is_none_or(|b| parents.as_slice().contains(&b)) =>
                {
                    FileWriteIntent::Merge {
                        target: result.status.target,
                        parents,
                        content,
                    }
                }
                _ => return Err(ProductError::InvalidInput),
            };
            commit_file_intent(
                session,
                objects,
                caller,
                files,
                OperationId::for_file_import(import),
                intent,
                entropy,
            )
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn create_mounted_file(
        &mut self,
        import: FileImportId,
        mount_operation: OperationId,
        parent: ResourceRef,
        name: EntryName,
        target: ResourceRef,
        profile: ProtocolProfileId,
        bytes: &[u8],
        entropy: &mut impl EntropySource,
    ) -> Result<(FileSaveReceipt, EntryId, FactId), ProductError> {
        self.create_mounted_file_with_policy(
            import,
            mount_operation,
            parent,
            name,
            target,
            profile,
            None,
            bytes,
            entropy,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn create_mounted_file_with_policy_presealed(
        &mut self,
        import: FileImportId,
        mount_operation: OperationId,
        parent: ResourceRef,
        name: EntryName,
        target: ResourceRef,
        profile: ProtocolProfileId,
        write_policy: Option<ResourceWritePolicy>,
        bytes: &[u8],
        presealed: Option<SealedWholeFile>,
        entropy: &mut impl EntropySource,
    ) -> Result<(FileSaveReceipt, EntryId, FactId), ProductError> {
        if target.domain != parent.domain || target == parent {
            return Err(ProductError::InvalidInput);
        }
        self.with_services(|session, objects, caller, files, directories| {
            let parent_policy =
                super::directories::validate_writable_parent_directory(session, caller, parent)?;
            let child_policy = write_policy.unwrap_or(parent_policy);
            let (receipt, mounted) = commit_whole_file(
                session,
                objects,
                caller,
                files,
                import,
                target,
                WholeFileSpec::Create {
                    profile,
                    write_policy: child_policy,
                },
                bytes,
                presealed,
                Some(MountSpec {
                    directories,
                    operation: mount_operation,
                    parent,
                    name,
                }),
                entropy,
            )?;
            let (entry, mount_fact) =
                mounted.ok_or(ProductError::Intent(IntentError::InvalidOperation))?;
            Ok((receipt, entry, mount_fact))
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn create_mounted_file_with_policy(
        &mut self,
        import: FileImportId,
        mount_operation: OperationId,
        parent: ResourceRef,
        name: EntryName,
        target: ResourceRef,
        profile: ProtocolProfileId,
        write_policy: Option<ResourceWritePolicy>,
        bytes: &[u8],
        entropy: &mut impl EntropySource,
    ) -> Result<(FileSaveReceipt, EntryId, FactId), ProductError> {
        self.create_mounted_file_with_policy_presealed(
            import,
            mount_operation,
            parent,
            name,
            target,
            profile,
            write_policy,
            bytes,
            None,
            entropy,
        )
    }

    pub fn create_file(
        &mut self,
        import: FileImportId,
        target: ResourceRef,
        profile: ProtocolProfileId,
        bytes: &[u8],
        entropy: &mut impl EntropySource,
    ) -> Result<FileSaveReceipt, ProductError> {
        self.create_file_with_policy(
            import,
            target,
            profile,
            ResourceWritePolicy::DomainEditors,
            bytes,
            entropy,
        )
    }

    pub fn create_file_presealed(
        &mut self,
        import: FileImportId,
        target: ResourceRef,
        profile: ProtocolProfileId,
        bytes: &[u8],
        presealed: Option<SealedWholeFile>,
        entropy: &mut impl EntropySource,
    ) -> Result<FileSaveReceipt, ProductError> {
        self.write_whole_file_presealed(
            import,
            target,
            Some(profile),
            None,
            Some(ResourceWritePolicy::DomainEditors),
            bytes,
            presealed,
            entropy,
        )
    }

    pub fn create_file_with_policy(
        &mut self,
        import: FileImportId,
        target: ResourceRef,
        profile: ProtocolProfileId,
        write_policy: ResourceWritePolicy,
        bytes: &[u8],
        entropy: &mut impl EntropySource,
    ) -> Result<FileSaveReceipt, ProductError> {
        self.write_whole_file_presealed(
            import,
            target,
            Some(profile),
            None,
            Some(write_policy),
            bytes,
            None,
            entropy,
        )
    }

    pub fn save_file(
        &mut self,
        import: FileImportId,
        target: ResourceRef,
        base: FileVersionId,
        bytes: &[u8],
        entropy: &mut impl EntropySource,
    ) -> Result<FileSaveReceipt, ProductError> {
        self.save_file_presealed(import, target, base, bytes, None, entropy)
    }

    pub fn save_file_presealed(
        &mut self,
        import: FileImportId,
        target: ResourceRef,
        base: FileVersionId,
        bytes: &[u8],
        presealed: Option<SealedWholeFile>,
        entropy: &mut impl EntropySource,
    ) -> Result<FileSaveReceipt, ProductError> {
        self.write_whole_file_presealed(
            import,
            target,
            None,
            Some(base),
            None,
            bytes,
            presealed,
            entropy,
        )
    }

    pub fn merge_file(
        &mut self,
        import: FileImportId,
        target: ResourceRef,
        parents: Vec<FileVersionId>,
        bytes: &[u8],
        entropy: &mut impl EntropySource,
    ) -> Result<FileSaveReceipt, ProductError> {
        self.merge_file_presealed(import, target, parents, bytes, None, entropy)
    }

    pub fn merge_file_presealed(
        &mut self,
        import: FileImportId,
        target: ResourceRef,
        parents: Vec<FileVersionId>,
        bytes: &[u8],
        presealed: Option<SealedWholeFile>,
        entropy: &mut impl EntropySource,
    ) -> Result<FileSaveReceipt, ProductError> {
        if parents.is_empty() {
            return Err(ProductError::InvalidInput);
        }
        let parents = CanonicalSet::new(parents);
        self.with_services(|session, objects, caller, files, _| {
            let (receipt, _) = commit_whole_file(
                session,
                objects,
                caller,
                files,
                import,
                target,
                WholeFileSpec::Merge { parents },
                bytes,
                presealed,
                None,
                entropy,
            )?;
            Ok(receipt)
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    fn write_whole_file_presealed(
        &mut self,
        import: FileImportId,
        target: ResourceRef,
        profile: Option<ProtocolProfileId>,
        base: Option<FileVersionId>,
        create_policy: Option<ResourceWritePolicy>,
        bytes: &[u8],
        presealed: Option<SealedWholeFile>,
        entropy: &mut impl EntropySource,
    ) -> Result<FileSaveReceipt, ProductError> {
        self.with_services(|session, objects, caller, files, _| {
            write_whole_file_in_services(
                session,
                objects,
                caller,
                files,
                import,
                target,
                profile,
                base,
                create_policy,
                bytes,
                presealed,
                entropy,
            )
        })
    }

    pub fn edit_file_range(
        &mut self,
        import: FileImportId,
        target: ResourceRef,
        base: FileVersionId,
        range: Range<u64>,
        replacement: &[u8],
        entropy: &mut impl EntropySource,
    ) -> Result<FileSaveReceipt, ProductError> {
        self.with_services(|session, objects, caller, files, _| {
            let work = session.kernel()?.open_local_work(caller)?;
            let handle = session
                .kernel()?
                .open_domain_index_handle(caller, target.domain)?;
            let index = session.load_domain_index_key(caller, &handle)?;
            ingest_bytes_and_construct(
                session,
                objects,
                &work,
                import,
                target,
                FileImportOrigin::ByteRange {
                    base,
                    start: range.start,
                    end: range.end,
                },
                &index,
                replacement,
                entropy,
            )?;
            let edit_done = session
                .file_edit_status(&work, import)
                .is_ok_and(|status| status.root.is_some());
            let assembly = session.open_file_edit(objects, caller, &work, import, entropy)?;
            if !edit_done {
                loop {
                    match session.advance_file_edit(objects, caller, &work, &assembly, entropy) {
                        Ok(Some(_)) => {}
                        Ok(None) => break,
                        Err(error) => {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "rollback cleanup while returning the primary file-edit error"
                            )]
                            let _ = session.cancel_file_edit(assembly);
                            return Err(error.into());
                        }
                    }
                }
            }
            let write_grant = session
                .resolve_needed_write_grant(caller, target)?
                .map(Box::new);
            let submission = files.submit_file_edit_with_grant(
                session,
                objects,
                caller,
                &work,
                assembly,
                write_grant,
                entropy,
            )?;
            finish_file_intent_status(
                session,
                objects,
                caller,
                files,
                submission.operation,
                target,
                entropy,
            )
        })
    }

    pub fn restore_file_version(
        &mut self,
        operation: OperationId,
        target: ResourceRef,
        source: FileVersionId,
        entropy: &mut impl EntropySource,
    ) -> Result<FileSaveReceipt, ProductError> {
        self.with_services(|session, objects, caller, files, _| {
            let intent = FileWriteIntent::Restore { target, source };
            commit_file_intent(session, objects, caller, files, operation, intent, entropy)
        })
    }

    pub fn read_file(&mut self, target: ResourceRef) -> Result<FileReadResult, ProductError> {
        self.with_session_and_objects(|session, objects, caller| {
            let proofs = session.cached_resource_seal_proofs(target)?;
            let handle =
                session
                    .kernel()?
                    .open_read(caller, target.domain, target.resource, &proofs)?;
            let current = session
                .kernel()?
                .file_history(&handle)?
                .current()
                .ok_or(ProductError::MissingEntry)?;
            let version = FileVersionId::from_fact_id(current);
            read_exact_file_version(session, objects, caller, target, version)
        })
    }

    pub fn read_file_version(
        &mut self,
        target: ResourceRef,
        version: FileVersionId,
    ) -> Result<FileReadResult, ProductError> {
        self.with_session_and_objects(|session, objects, caller| {
            read_exact_file_version(session, objects, caller, target, version)
        })
    }

    pub fn read_file_range(
        &mut self,
        target: ResourceRef,
        version: FileVersionId,
        range: Range<u64>,
    ) -> Result<Vec<u8>, ProductError> {
        self.with_session_and_objects(|session, objects, caller| {
            let handle = session
                .kernel()?
                .open_domain_index_handle(caller, target.domain)?;
            let index = session.load_domain_index_key(caller, &handle)?;
            read_range_into_vec(session, objects, caller, target, version, &index, range)
        })
    }

    /// Prepare a lease-protected concurrent file read if the underlying
    /// `ObjectRepository` provides a lock-free `ConcurrentObjectReader`.
    /// Returns `Ok(None)` when serialized reading via `read_file*` is required.
    pub fn begin_leased_file_read(
        &mut self,
        target: ResourceRef,
        version: Option<FileVersionId>,
        range: Option<Range<u64>>,
    ) -> Result<Option<LeasedFileRead>, ProductError> {
        self.with_session_and_objects(|session, objects, caller| {
            let Some(reader) = objects.concurrent_reader() else {
                return Ok(None);
            };
            if reader.store_id() != objects.store_id() {
                return Err(IntentError::InvalidStore.into());
            }
            let proofs = session.cached_resource_seal_proofs(target)?;
            let resolved_version = match version {
                Some(v) => v,
                None => {
                    let handle = session.kernel()?.open_read(
                        caller,
                        target.domain,
                        target.resource,
                        &proofs,
                    )?;
                    let current = session
                        .kernel()?
                        .file_history(&handle)?
                        .current()
                        .ok_or(ProductError::MissingEntry)?;
                    FileVersionId::from_fact_id(current)
                }
            };
            let file_handle = session.kernel()?.open_file_read(
                caller,
                FileReadRequest {
                    target,
                    version: resolved_version.fact_id(),
                    proofs: &proofs,
                },
            )?;
            let content = session
                .kernel()?
                .read_file_version(&file_handle)?
                .content
                .clone();
            let total_length = content.length();
            let root_id = content.root_id();
            let resolved_range = range.unwrap_or(0..total_length);
            if resolved_range.start > resolved_range.end || resolved_range.end > total_length {
                return Err(ObjectError::InvalidRange.into());
            }
            if !session.retention()?.has_complete_closure(root_id) {
                return Err(IntentError::Retention(RetentionError::MissingObject(root_id)).into());
            }
            let idx_handle = session
                .kernel()?
                .open_domain_index_handle(caller, target.domain)?;
            let index = session.load_domain_index_key(caller, &idx_handle)?;
            session
                .kernel()?
                .check_domain_index_key(target.domain, &index)?;
            let lease = session.acquire_file_lease(&file_handle)?;
            Ok(Some((
                LeasedFileReadPlan {
                    target,
                    version: resolved_version,
                    total_length,
                    range: resolved_range,
                    root: content.into_root(),
                    index,
                    lease,
                },
                reader,
            )))
        })
    }

    /// Release the object lease and reverify caller read qualification before
    /// exposing bytes decrypted off-lock.
    pub fn finish_leased_file_read(
        &mut self,
        plan: LeasedFileReadPlan,
    ) -> Result<(), ProductError> {
        let target = plan.target;
        let version = plan.version;
        let lease = plan.lease;
        self.with_session_and_objects(|session, _, caller| {
            let release_res = session.release_object_lease(lease);
            let proofs = session.cached_resource_seal_proofs(target)?;
            let _ = session.kernel()?.open_file_read(
                caller,
                FileReadRequest {
                    target,
                    version: version.fact_id(),
                    proofs: &proofs,
                },
            )?;
            release_res?;
            Ok(())
        })
    }

    pub fn list_file_history(
        &mut self,
        target: ResourceRef,
    ) -> Result<FileHistoryListing, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let proofs = session.cached_resource_seal_proofs(target)?;
            let kernel = session.kernel()?;
            let handle = kernel.open_read(caller, target.domain, target.resource, &proofs)?;
            let history = kernel.file_history(&handle)?;
            let current = history.current().map(FileVersionId::from_fact_id);
            let mut versions = Vec::with_capacity(history.versions().len());
            for id in history.versions() {
                let fact = kernel.read_fact(&handle, *id)?;
                let ResourceMetadata::File(file) = &fact.body().metadata else {
                    return Err(RuleError::WrongResourceKind.into());
                };
                versions.push(FileHistoryEntry {
                    version: FileVersionId::from_fact_id(*id),
                    author: fact.body().author.subject,
                    total_length: file.content.length(),
                    parents: fact.body().parents.clone(),
                    adopted_from: file.adopted_from,
                });
            }
            Ok(FileHistoryListing {
                target,
                current,
                versions,
            })
        })
    }

    pub fn list_file_tips(
        &mut self,
        target: ResourceRef,
    ) -> Result<Vec<FileVersionId>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let proofs = session.cached_resource_seal_proofs(target)?;
            let kernel = session.kernel()?;
            let handle = kernel.open_read(caller, target.domain, target.resource, &proofs)?;
            let history = kernel.file_history(&handle)?;
            let mut has_eligible_child = BTreeSet::new();
            let mut eligible = Vec::with_capacity(history.versions().len());
            for id in history.versions() {
                let fact = kernel.read_fact(&handle, *id)?;
                if !matches!(fact.body().metadata, ResourceMetadata::File(_)) {
                    return Err(RuleError::WrongResourceKind.into());
                }
                for parent in fact.body().parents.as_slice() {
                    has_eligible_child.insert(*parent);
                }
                eligible.push(*id);
            }
            Ok(eligible
                .into_iter()
                .filter(|id| !has_eligible_child.contains(id))
                .map(FileVersionId::from_fact_id)
                .collect())
        })
    }

    /// Collect root `ObjectId`s for every active file tip across readable
    /// domains (optionally filtered by domain or explicit resource set). If a
    /// tip's body closure is not yet locally complete, the newest locally
    /// complete fallback version is also preserved so readers never lose
    /// fallback availability mid-download.
    pub fn live_current_file_roots(
        &mut self,
        allowed_domains: Option<&BTreeSet<AccessDomainId>>,
        allowed_resources: Option<&BTreeSet<(AccessDomainId, ResourceId)>>,
    ) -> Result<BTreeSet<protocol_types::ObjectId>, ProductError> {
        let mut keep_roots = BTreeSet::new();
        self.with_session_and_objects(|session, _, caller| {
            let kernel = session.kernel()?;
            let retention = session.retention()?;
            let domains = kernel.domain_ids();
            for domain in domains {
                if let Some(allowed) = allowed_domains
                    && !allowed.contains(&domain)
                {
                    continue;
                }
                let Ok(resources) = kernel.domain_resources(caller, domain) else {
                    continue;
                };
                for resource in resources {
                    if let Some(allowed) = allowed_resources
                        && !allowed.contains(&(domain, resource))
                    {
                        continue;
                    }
                    let target = ResourceRef { domain, resource };
                    let proofs = session.cached_resource_seal_proofs(target)?;
                    let Ok(handle) = kernel.open_read(caller, domain, resource, &proofs) else {
                        continue;
                    };
                    match kernel.resource_kind(&handle) {
                        Ok(Some(ResourceKind::AppendLog)) => {
                            let Ok(history) = kernel.log_history(&handle) else {
                                continue;
                            };
                            for &fact_id in history.segments() {
                                if let Ok(LogFact::AppendSegment(seg)) =
                                    kernel.read_log_fact(&handle, fact_id)
                                    && let Some(content) = seg.body.external_content()
                                {
                                    keep_roots.insert(content.root_id());
                                }
                            }
                        }
                        Ok(Some(ResourceKind::File)) => {
                            let Ok(history) = kernel.file_history(&handle) else {
                                continue;
                            };
                            let versions = history.versions();
                            if versions.is_empty() {
                                continue;
                            }
                            let mut has_child = BTreeSet::new();
                            let mut root_by_fact = BTreeMap::new();
                            for &fact_id in versions {
                                if let Ok(fact) = kernel.read_fact(&handle, fact_id)
                                    && let ResourceMetadata::File(fv) = &fact.body().metadata
                                {
                                    for &parent in fact.body().parents.as_slice() {
                                        has_child.insert(parent);
                                    }
                                    root_by_fact.insert(fact_id, fv.content.root_id());
                                }
                            }
                            let mut need_fallback = false;
                            for (&fact_id, &root_id) in &root_by_fact {
                                if !has_child.contains(&fact_id) {
                                    keep_roots.insert(root_id);
                                    if !retention.has_complete_closure(root_id) {
                                        need_fallback = true;
                                    }
                                }
                            }
                            if need_fallback {
                                for &fact_id in versions.iter().rev() {
                                    if let Some(&root_id) = root_by_fact.get(&fact_id)
                                        && retention.has_complete_closure(root_id)
                                    {
                                        keep_roots.insert(root_id);
                                        break;
                                    }
                                }
                            }
                        }
                        Ok(Some(ResourceKind::Directory) | None) | Err(_) => continue,
                    }
                }
            }
            Ok(())
        })?;
        Ok(keep_roots)
    }

    /// Resume any crash-interrupted deletions and collect all unprotected
    /// cached body objects outside the storage closure of `keep_roots`.
    /// Never removes any object protected by a `ProtectionRoot` or active lease.
    pub fn collect_garbage(
        &mut self,
        keep_roots: &BTreeSet<protocol_types::ObjectId>,
        entropy: &mut impl EntropySource,
    ) -> Result<GcReport, ProductError> {
        self.with_session_and_objects(|session, objects, _| {
            let resumed_objects = session.advance_collection_batch(objects, entropy)?;
            let mut keep_objects = BTreeSet::new();
            {
                let retention = session.retention()?;
                for &root in keep_roots {
                    retention.collect_closure(root, &mut keep_objects);
                }
            }
            let unprotected = session.retention()?.unprotected_present_objects();
            let mut candidate_ids = Vec::new();
            let mut candidate_bytes = 0_u64;
            for (id, len) in unprotected {
                if !keep_objects.contains(&id) {
                    candidate_ids.push(id);
                    candidate_bytes = candidate_bytes.saturating_add(len);
                }
            }
            if candidate_ids.is_empty() {
                return Ok(GcReport {
                    resumed_objects,
                    reclaimed_objects: 0,
                    reclaimed_bytes: 0,
                });
            }
            let candidates = CanonicalSet::new(candidate_ids);
            match session.collect_unprotected_objects(objects, &candidates, entropy) {
                Ok(reclaimed_objects) => Ok(GcReport {
                    resumed_objects,
                    reclaimed_objects,
                    reclaimed_bytes: if reclaimed_objects == 0 {
                        0
                    } else {
                        candidate_bytes
                    },
                }),
                Err(IntentError::Retention(
                    replica_kernel::retention::RetentionError::IncompleteClosure(_),
                )) => Ok(GcReport {
                    resumed_objects,
                    reclaimed_objects: 0,
                    reclaimed_bytes: 0,
                }),
                Err(error) => Err(error.into()),
            }
        })
    }

    /// Run `compact_snapshot` if the uncompacted session tail has reached the
    /// compaction threshold.
    pub fn compact_snapshot_if_needed(
        &mut self,
        entropy: &mut impl EntropySource,
    ) -> Result<bool, ProductError> {
        self.with_session_and_objects(|session, _, _| {
            if session.needs_compaction() {
                Ok(session.compact_snapshot(entropy)?)
            } else {
                Ok(false)
            }
        })
    }

    pub fn batch_file_current_meta(
        &mut self,
        targets: &[ResourceRef],
    ) -> Result<Vec<BatchFileMetaEntry>, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let mut out = Vec::with_capacity(targets.len());
            for &target in targets {
                let proofs = match session.cached_resource_seal_proofs(target) {
                    Ok(p) => p,
                    Err(
                        IntentError::Retention(
                            replica_kernel::retention::RetentionError::MissingObject(_),
                        )
                        | IntentError::MissingWorkObject
                        | IntentError::MissingFileObject(_),
                    ) => {
                        out.push((target, None));
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                };
                let kernel = session.kernel()?;
                let handle = match kernel.open_read(caller, target.domain, target.resource, &proofs)
                {
                    Ok(h) => h,
                    Err(
                        RuleError::MissingResource(_)
                        | RuleError::MissingFact(_)
                        | RuleError::MissingControl(_)
                        | RuleError::WaitingKeys
                        | RuleError::WaitingSeal,
                    ) => {
                        out.push((target, None));
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                };
                let history = match kernel.file_history(&handle) {
                    Ok(h) => h,
                    Err(
                        RuleError::MissingResource(_)
                        | RuleError::MissingFact(_)
                        | RuleError::WrongResourceKind,
                    ) => {
                        out.push((target, None));
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                };
                let Some(current) = history.current() else {
                    out.push((target, None));
                    continue;
                };
                let fact = match kernel.read_fact(&handle, current) {
                    Ok(f) => f,
                    Err(RuleError::MissingFact(_)) => {
                        out.push((target, None));
                        continue;
                    }
                    Err(e) => return Err(e.into()),
                };
                let meta = match &fact.body().metadata {
                    ResourceMetadata::File(file) => {
                        Some((file.content.length(), FileVersionId::from_fact_id(current)))
                    }
                    _ => None,
                };
                out.push((target, meta));
            }
            Ok(out)
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn share_file_isolated(
        &mut self,
        operation: OperationId,
        source: ResourceRef,
        version: Option<FileVersionId>,
        new_domain: AccessDomainId,
        new_resource: ResourceId,
        profile: ProtocolProfileId,
        recipients: BTreeMap<UserId, Role>,
        mount_in: Option<(ResourceRef, EntryName)>,
        entropy: &mut impl EntropySource,
    ) -> Result<ShareFileReceipt, ProductError> {
        self.with_services(|session, objects, caller, files, directories| {
            share_file_isolated_inner(
                session,
                objects,
                caller,
                files,
                directories,
                operation,
                source,
                version,
                new_domain,
                new_resource,
                profile,
                recipients,
                mount_in,
                entropy,
            )
        })
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit protocol/kernel parameters avoid transient parameter structs"
)]
fn share_file_isolated_inner<R: Repository>(
    session: &mut ResourceSession<R>,
    objects: &mut impl ObjectRepository,
    caller: &Caller,
    files: &mut FileIntentService,
    directories: &DirectoryIntentService,
    operation: OperationId,
    source: ResourceRef,
    requested_version: Option<FileVersionId>,
    new_domain: AccessDomainId,
    new_resource: ResourceId,
    profile: ProtocolProfileId,
    recipients: BTreeMap<UserId, Role>,
    mount_in: Option<(ResourceRef, EntryName)>,
    entropy: &mut impl EntropySource,
) -> Result<ShareFileReceipt, ProductError> {
    if recipients.values().any(|role| *role == Role::Owner) {
        return Err(ProductError::InvalidInput);
    }
    let subject = session.kernel()?.caller_subject(caller)?;
    let new_target = ResourceRef {
        domain: new_domain,
        resource: new_resource,
    };

    let (mut workflow, mut record) = match ProductOperation::load(session, subject, operation)? {
        Some((op, record)) => {
            let ProductWorkflowState::ShareFile(ref state) = op.state else {
                return Err(IntentError::OperationConflict.into());
            };
            if state.source != source
                || state.requested_version != requested_version
                || state.new_domain != new_domain
                || state.new_resource != new_resource
                || state.profile != profile
                || state.recipients != recipients
                || state.mount_in != mount_in
            {
                return Err(IntentError::OperationConflict.into());
            }
            if state.completed {
                let version = state
                    .completed_version
                    .ok_or(IntentError::InvalidOperation)?;
                return Ok(ShareFileReceipt {
                    operation,
                    target: new_target,
                    version,
                    mounted_entry: state.mounted_entry,
                });
            }
            (op, Some(record))
        }
        None => {
            let mount_proofs = match &mount_in {
                Some((dir, _)) => Some(session.cached_resource_seal_proofs(*dir)?),
                None => None,
            };
            let source_proofs = session.cached_resource_seal_proofs(source)?;
            let kernel = session.kernel()?;
            for &user in recipients.keys() {
                let identity = kernel.identity(user)?;
                if identity.active_devices()?.is_empty() {
                    return Err(RuleError::NotAuthorized.into());
                }
            }
            if let (Some((dir, _)), Some(proofs)) = (&mount_in, &mount_proofs) {
                kernel.authority(dir.domain)?.can_edit(subject.user)?;
                kernel.open_read(caller, dir.domain, dir.resource, proofs)?;
            }
            let source_version = match requested_version {
                Some(version) => {
                    let read = kernel.open_file_read(
                        caller,
                        FileReadRequest {
                            target: source,
                            version: version.fact_id(),
                            proofs: &source_proofs,
                        },
                    )?;
                    kernel.read_file_version(&read)?;
                    version
                }
                None => {
                    let read =
                        kernel.open_read(caller, source.domain, source.resource, &source_proofs)?;
                    let current = kernel
                        .file_history(&read)?
                        .current()
                        .ok_or(ProductError::MissingEntry)?;
                    FileVersionId::from_fact_id(current)
                }
            };
            let domain_nonce = IntentNonce::from_bytes(random(entropy)?);
            let mut member_nonces = BTreeMap::new();
            for &user in recipients.keys() {
                if user != subject.user {
                    member_nonces.insert(user, IntentNonce::from_bytes(random(entropy)?));
                }
            }
            let rotate_nonce = IntentNonce::from_bytes(random(entropy)?);
            let seal_nonce = IntentNonce::from_bytes(random(entropy)?);
            let op = ProductOperation {
                subject,
                id: operation,
                state: ProductWorkflowState::ShareFile(Box::new(ShareFileWorkflow {
                    source,
                    requested_version,
                    source_version,
                    new_domain,
                    new_resource,
                    profile,
                    recipients,
                    mount_in,
                    domain_nonce,
                    member_nonces,
                    rotate_nonce,
                    seal_nonce,
                    completed_version: None,
                    mounted_entry: None,
                    completed: false,
                })),
            };
            op.save(session, None, entropy)?;
            let (_, stored) = ProductOperation::load(session, subject, operation)?
                .ok_or(IntentError::InvalidOperation)?;
            (op, Some(stored))
        }
    };

    let ProductWorkflowState::ShareFile(state) = workflow.state.clone() else {
        unreachable!();
    };

    // Step A: create new isolated domain at phase 0 if not yet created.
    ensure_domain_created(
        session,
        caller,
        new_domain,
        protocol_types::DomainVisibility::PrivateEncrypted,
        state.domain_nonce,
        entropy,
    )?;

    // Step B: add non-owner recipients while the domain still awaits its phase-1
    // key distribution so phase 1 excludes source history and reaches all recipients.
    if matches!(
        session
            .kernel()?
            .open_phase_secret_handle(caller, new_domain),
        Err(RuleError::WaitingKeys)
    ) {
        for (&user, &role) in &state.recipients {
            if user == subject.user {
                continue;
            }
            let change_nonce = *state
                .member_nonces
                .get(&user)
                .ok_or(IntentError::InvalidOperation)?;
            if let Ok(authority) = session.kernel()?.authority(new_domain)
                && authority
                    .member_role(user)
                    .is_ok_and(|existing| existing == Some(role))
            {
                continue;
            }
            set_domain_member_only(
                session,
                caller,
                new_domain,
                user,
                role,
                change_nonce,
                entropy,
            )?;
        }
    }

    // Step C: ensure new_domain has its phase 1 keys & CryptoReady (with all recipients!).
    ensure_domain_and_phase_ready(
        session,
        caller,
        new_domain,
        profile,
        protocol_types::DomainVisibility::PrivateEncrypted,
        state.domain_nonce,
        state.rotate_nonce,
        OperationId::for_workflow_step(operation, 0),
        entropy,
    )?;

    // Step D: stream plaintext from verified source version into fresh import under new_domain.
    let version = if let Some(version) = state.completed_version {
        version
    } else {
        let import_id = FileImportId::for_workflow(operation);
        let file_op_id = OperationId::for_file_import(import_id);
        let version = match files.observe(session, caller, file_op_id) {
            Ok(status) if status.stage == FileOperationStage::MetadataCommitted => {
                FileVersionId::from_fact_id(
                    status
                        .metadata
                        .ok_or(ProductError::Intent(IntentError::InvalidOperation))?,
                )
            }
            _ => {
                let work = session.kernel()?.open_local_work(caller)?;
                let new_index_handle = session
                    .kernel()?
                    .open_domain_index_handle(caller, new_domain)?;
                let new_index = session.load_domain_index_key(caller, &new_index_handle)?;
                let result = stream_source_into_import(
                    session,
                    objects,
                    caller,
                    &work,
                    import_id,
                    state.source,
                    state.source_version,
                    new_target,
                    &new_index,
                    entropy,
                )?;
                let intent = FileWriteIntent::Create {
                    target: new_target,
                    profile,
                    content: FileContentRef::new(Arc::new(result.root))?,
                    write_policy: ResourceWritePolicy::DomainEditors,
                };
                let receipt = commit_file_intent(
                    session, objects, caller, files, file_op_id, intent, entropy,
                )?;
                receipt.version
            }
        };
        if let ProductWorkflowState::ShareFile(ref mut s) = workflow.state {
            s.completed_version = Some(version);
        }
        let rev = workflow.save(session, record.take().map(|r| r.revision), entropy)?;
        let (_, stored) = ProductOperation::load(session, subject, operation)?
            .ok_or(IntentError::InvalidOperation)?;
        debug_assert_eq!(stored.revision, rev);
        record = Some(stored);
        version
    };

    // Step E: seal new_domain so recipients see the admitted file immediately.
    seal_domain_with_nonce(session, caller, new_domain, state.seal_nonce, entropy)?;

    // Step F: optionally mount the new shared file in a directory.
    let mounted_entry = if let Some((dir, name)) = state.mount_in.clone() {
        if let Some(entry) = state.mounted_entry {
            Some(entry)
        } else {
            let mount_grant = session
                .resolve_needed_write_grant(caller, dir)?
                .map(Box::new);
            let status = directories.execute_with_stored_keys_with_grant(
                session,
                caller,
                OperationId::for_workflow_step(operation, 1),
                DirectoryWriteIntent::CreateEntry {
                    directory: dir,
                    name,
                    target: new_target,
                },
                mount_grant,
                entropy,
            )?;
            let mounted = (
                status
                    .entry
                    .ok_or(ProductError::Intent(IntentError::InvalidOperation))?,
                status
                    .metadata
                    .ok_or(ProductError::Intent(IntentError::InvalidOperation))?,
            );
            if let ProductWorkflowState::ShareFile(ref mut s) = workflow.state {
                s.mounted_entry = Some(mounted);
            }
            Some(mounted)
        }
    } else {
        None
    };

    if let ProductWorkflowState::ShareFile(ref mut s) = workflow.state {
        s.completed = true;
    }
    workflow.save(session, record.take().map(|r| r.revision), entropy)?;

    Ok(ShareFileReceipt {
        operation,
        target: new_target,
        version,
        mounted_entry,
    })
}

pub(super) fn set_domain_member_only<R: Repository>(
    session: &mut ResourceSession<R>,
    caller: &Caller,
    domain: AccessDomainId,
    user: UserId,
    role: Role,
    change_nonce: IntentNonce,
    entropy: &mut impl EntropySource,
) -> Result<(), ProductError> {
    let seal = HistorySealIndex::empty(domain);
    let authority = session.kernel()?.authority(domain)?;
    if authority.status() == replica_kernel::ControlStatus::WaitingSeal {
        let heads = authority.heads();
        let [pending_id] = heads.as_slice() else {
            return Err(RuleError::ControlFork.into());
        };
        let pending = authority
            .pending(*pending_id)
            .cloned()
            .ok_or(RuleError::InvalidChange)?;
        if pending.request.body.action.change
            == (replica_kernel::authority::DomainChange::SetMember {
                user,
                role: Some(role),
            })
            && pending.request.body.nonce == change_nonce
            && pending.request.body.action.seal == seal.commitment()
        {
            session.finish_domain(domain, *pending_id, &seal, entropy)?;
            return Ok(());
        }
        return Err(RuleError::WaitingSeal.into());
    }
    let record = super::domains::issue_domain_proposal_with_stored_keys(
        session,
        caller,
        domain,
        replica_kernel::authority::DomainProposal {
            change: replica_kernel::authority::DomainChange::SetMember {
                user,
                role: Some(role),
            },
            seal: seal.commitment(),
        },
        change_nonce,
        entropy,
    )?;
    let control = protocol_types::DomainControlId::from_object_id(record.object_id());
    session.finish_domain(domain, control, &seal, entropy)?;
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit protocol/kernel parameters avoid transient parameter structs"
)]
fn stream_source_into_import<R: Repository>(
    session: &mut ResourceSession<R>,
    objects: &mut impl ObjectRepository,
    caller: &Caller,
    work: &LocalWorkHandle,
    import: FileImportId,
    source: ResourceRef,
    source_version: FileVersionId,
    target: ResourceRef,
    new_index: &DomainIndexKey,
    entropy: &mut impl EntropySource,
) -> Result<FileImportResult, ProductError> {
    let status = session.begin_file_import(
        work,
        import,
        &FileImportInput {
            target,
            origin: FileImportOrigin::Whole { base: None },
            index: new_index,
        },
        entropy,
    )?;

    if status.phase == FileImportPhase::Receiving {
        let source_proofs = session.cached_resource_seal_proofs(source)?;
        let read_handle = session.kernel()?.open_file_read(
            caller,
            FileReadRequest {
                target: source,
                version: source_version.fact_id(),
                proofs: &source_proofs,
            },
        )?;
        let total_length = session
            .kernel()?
            .read_file_version(&read_handle)?
            .content
            .length();
        let source_index_handle = session
            .kernel()?
            .open_domain_index_handle(caller, source.domain)?;
        let source_index = session.load_domain_index_key(caller, &source_index_handle)?;
        let mut cursor = status.received;
        if cursor <= total_length {
            let mut stream = session.open_file_range(
                objects,
                caller,
                FileReadRequest {
                    target: source,
                    version: source_version.fact_id(),
                    proofs: &source_proofs,
                },
                &source_index,
                cursor..total_length,
            )?;
            loop {
                match session.read_file_range(objects, caller, &mut stream) {
                    Ok(FileReadStep::Progress(_)) => {}
                    Ok(FileReadStep::Fragment(fragment)) => {
                        if let Err(error) = append_import_slice(
                            session,
                            objects,
                            work,
                            import,
                            &mut cursor,
                            fragment.as_bytes(),
                            entropy,
                        ) {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "rollback cleanup while returning the primary file-import error"
                            )]
                            let _ = session.cancel_file_range(stream);
                            return Err(error);
                        }
                    }
                    Ok(FileReadStep::Complete) => break,
                    Err(error) => {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "rollback cleanup while returning the primary file-read error"
                        )]
                        let _ = session.cancel_file_range(stream);
                        return Err(error.into());
                    }
                }
            }
            session.finish_file_range(objects, caller, stream)?;
        }
        session.finish_file_import(work, import, entropy)?;
    }
    while session
        .advance_file_import(objects, work, import, entropy)?
        .is_some()
    {}
    Ok(session.read_file_import_result(objects, work, import)?)
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit protocol/kernel parameters avoid transient parameter structs"
)]
fn ingest_bytes_and_construct<R: Repository>(
    session: &mut ResourceSession<R>,
    objects: &mut impl ObjectRepository,
    work: &LocalWorkHandle,
    import: FileImportId,
    target: ResourceRef,
    origin: FileImportOrigin,
    index: &DomainIndexKey,
    bytes: &[u8],
    entropy: &mut impl EntropySource,
) -> Result<FileImportResult, ProductError> {
    let status = session.begin_file_import(
        work,
        import,
        &FileImportInput {
            target,
            origin,
            index,
        },
        entropy,
    )?;
    if status.phase == FileImportPhase::Receiving {
        let start = usize::try_from(status.received).map_err(|_| ProductError::InvalidInput)?;
        if start > bytes.len() {
            return Err(ProductError::InvalidInput);
        }
        let mut cursor = status.received;
        append_import_slice(
            session,
            objects,
            work,
            import,
            &mut cursor,
            &bytes[start..],
            entropy,
        )?;
        session.finish_file_import(work, import, entropy)?;
    }
    while session
        .advance_file_import(objects, work, import, entropy)?
        .is_some()
    {}
    Ok(session.read_file_import_result(objects, work, import)?)
}

fn append_import_slice<R: Repository>(
    session: &mut ResourceSession<R>,
    objects: &mut impl ObjectRepository,
    work: &LocalWorkHandle,
    import: FileImportId,
    cursor: &mut u64,
    bytes: &[u8],
    entropy: &mut impl EntropySource,
) -> Result<(), ProductError> {
    let mut remaining = bytes;
    while !remaining.is_empty() {
        while session.file_import_status(work, import)?.ready {
            session.advance_file_import(objects, work, import, entropy)?;
        }
        let append = session.append_file_import(work, import, *cursor, remaining, entropy)?;
        if append.accepted == 0 {
            if !session.file_import_status(work, import)?.ready {
                return Err(IntentError::InvalidFileImport.into());
            }
            continue;
        }
        *cursor = cursor
            .checked_add(append.accepted as u64)
            .ok_or(ProductError::InvalidInput)?;
        remaining = &remaining[append.accepted..];
    }
    Ok(())
}

#[derive(Clone, Debug)]
enum WholeFileSpec {
    Create {
        profile: ProtocolProfileId,
        write_policy: ResourceWritePolicy,
    },
    Save {
        base: FileVersionId,
    },
    Merge {
        parents: CanonicalSet<FileVersionId>,
    },
}

impl WholeFileSpec {
    fn into_intent(self, target: ResourceRef, content: FileContentRef) -> FileWriteIntent {
        match self {
            Self::Create {
                profile,
                write_policy,
            } => FileWriteIntent::Create {
                target,
                profile,
                content,
                write_policy,
            },
            Self::Save { base } => FileWriteIntent::Save {
                target,
                base,
                content,
            },
            Self::Merge { parents } => FileWriteIntent::Merge {
                target,
                parents,
                content,
            },
        }
    }

    fn matches_committed(
        &self,
        intent: &FileWriteIntent,
        target: ResourceRef,
        byte_len: u64,
    ) -> bool {
        match (intent, self) {
            (
                FileWriteIntent::Create {
                    target: t,
                    profile: p,
                    content,
                    write_policy: wp,
                },
                Self::Create {
                    profile,
                    write_policy,
                },
            ) => *t == target && p == profile && wp == write_policy && content.length() == byte_len,
            (
                FileWriteIntent::Save {
                    target: t,
                    base: b,
                    content,
                },
                Self::Save { base },
            ) => *t == target && b == base && content.length() == byte_len,
            (
                FileWriteIntent::Merge {
                    target: t,
                    parents: ps,
                    content,
                },
                Self::Merge { parents },
            ) => *t == target && ps == parents && content.length() == byte_len,
            _ => false,
        }
    }

    fn fallback_parts(
        &self,
    ) -> (
        FileImportOrigin,
        Option<ProtocolProfileId>,
        Option<FileVersionId>,
        Option<ResourceWritePolicy>,
    ) {
        match self {
            Self::Create {
                profile,
                write_policy,
            } => (
                FileImportOrigin::Whole { base: None },
                Some(*profile),
                None,
                Some(*write_policy),
            ),
            Self::Save { base } => (
                FileImportOrigin::Whole { base: Some(*base) },
                None,
                Some(*base),
                None,
            ),
            Self::Merge { parents } => (
                FileImportOrigin::WholeMerge {
                    parents: parents.clone(),
                },
                None,
                None,
                None,
            ),
        }
    }
}

struct MountSpec<'a> {
    directories: &'a DirectoryIntentService,
    operation: OperationId,
    parent: ResourceRef,
    name: EntryName,
}

pub(super) fn seal_whole_file_in_memory(
    domain: AccessDomainId,
    index: &DomainIndexKey,
    bytes: &[u8],
    entropy: &mut impl EntropySource,
) -> Result<(ManifestDescriptor, Vec<CipherObjectV1>), ProductError> {
    let mut chunker = FileChunker::new(index);
    let mut builder = ManifestBuilder::new(domain);
    let mut objects = Vec::new();
    let mut remaining = bytes;
    let mut input_finished = false;

    loop {
        if let Some(pending) = builder.pending_manifest() {
            let sealed = seal_manifest(domain, pending.node(), pending.position(), entropy)?;
            let obj = sealed.object.clone();
            builder.accept_manifest(sealed)?;
            objects.push(obj);
            continue;
        }
        if let Some(plaintext) = chunker.pending_bytes() {
            let sealed = seal_chunk(index, plaintext, entropy)?;
            let descriptor = sealed.descriptor;
            let obj = sealed.object;
            builder.push_chunk(descriptor)?;
            chunker.consume_chunk()?;
            objects.push(obj);
            if chunker.is_complete() {
                builder.finish_input();
            }
            continue;
        }
        if !remaining.is_empty() {
            let accepted = chunker.push(remaining)?;
            if accepted == 0 {
                return Err(IntentError::InvalidFileImport.into());
            }
            remaining = &remaining[accepted..];
            continue;
        }
        if !input_finished {
            chunker.finish_input();
            input_finished = true;
            if chunker.is_complete() {
                builder.finish_input();
            }
            continue;
        }
        break;
    }

    Ok((builder.into_root()?, objects))
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit protocol/kernel parameters avoid transient parameter structs"
)]
fn commit_whole_file<R: Repository>(
    session: &mut ResourceSession<R>,
    objects: &mut impl ObjectRepository,
    caller: &Caller,
    files: &mut FileIntentService,
    import: FileImportId,
    target: ResourceRef,
    spec: WholeFileSpec,
    bytes: &[u8],
    presealed: Option<SealedWholeFile>,
    mount: Option<MountSpec<'_>>,
    entropy: &mut impl EntropySource,
) -> Result<(FileSaveReceipt, Option<(EntryId, FactId)>), ProductError> {
    let subject = session.kernel()?.caller_subject(caller)?;
    let file_op_id = OperationId::for_file_import(import);
    let has_import = session.has_file_import(subject, import);
    let (existing_file, existing_dir) = {
        let (_, store) = session.parts()?;
        let file_key = FileOperation::key(store, subject, file_op_id)?;
        let existing_file = FileOperation::load(store, file_key, subject, file_op_id)?;
        let existing_dir = if let Some(mount) = &mount {
            let dir_key = DirectoryOperation::key(store, subject, mount.operation)?;
            DirectoryOperation::load(store, dir_key, subject, mount.operation)?
        } else {
            None
        };
        (existing_file, existing_dir)
    };

    if !has_import && existing_file.is_none() && existing_dir.is_none() {
        let file_grant = session.resolve_needed_write_grant(caller, target)?;
        let mount_grant = match &mount {
            Some(mount) => session.resolve_needed_write_grant(caller, mount.parent)?,
            None => None,
        };
        session
            .kernel()?
            .open_read(caller, target.domain, target.resource, &[])?;
        if let Some(mount) = &mount {
            session
                .kernel()?
                .open_read(caller, mount.parent.domain, mount.parent.resource, &[])?;
        }
        let (root, cipher_objects) = match presealed {
            Some(sealed) => {
                let expected_commitment = session
                    .kernel()?
                    .authority(target.domain)?
                    .domain_index_binding()
                    .commitment;
                let expected_digest = blake3::hash(bytes);
                if sealed.domain != target.domain
                    || sealed.length != bytes.len() as u64
                    || sealed.index_commitment != expected_commitment
                    || blake3::Hash::from_bytes(sealed.plaintext_digest) != expected_digest
                {
                    return Err(ProductError::InvalidInput);
                }
                (sealed.root, sealed.objects)
            }
            None => {
                let handle = session
                    .kernel()?
                    .open_domain_index_handle(caller, target.domain)?;
                let index = session.load_domain_index_key(caller, &handle)?;
                seal_whole_file_in_memory(target.domain, &index, bytes, entropy)?
            }
        };
        let content = FileContentRef::new(Arc::new(root))?;
        let file_intent = spec.into_intent(target, content);
        let signer = session.local_device_key(subject)?;

        let (file_prepared, file_write, mount_prepared, dir_write, mount_ids) = {
            let (kernel, store) = session.parts()?;
            let file_grant_box = file_grant.map(Box::new);
            FileIntentService::check_access(
                kernel,
                caller,
                &file_intent,
                file_grant_box.as_deref(),
            )?;
            let proposal = FileIntentService::resolve(kernel, caller, &file_intent)?;
            let plan =
                kernel.plan_file_version_with_grant(caller, &proposal, file_grant_box.clone())?;
            let file_fixed = plan.fact().clone();
            kernel.check_file_fact_context_with_grant(
                caller,
                &file_fixed.context(),
                file_grant_box.as_deref(),
            )?;
            let file_secret = crate::facts::load_fact_secret(kernel, store, &file_fixed.context())?;
            let file_prepared = kernel.prepare_fixed_file_admission(
                caller,
                &file_fixed,
                &file_secret,
                &signer,
                entropy,
            )?;
            let file_op = FileOperation {
                subject,
                id: file_op_id,
                intent: file_intent,
                fact: Some(file_fixed),
                candidate: Some(file_prepared.fact().original().clone()),
                committed: true,
                write_grant: file_grant_box,
            };
            let file_key = FileOperation::key(store, subject, file_op_id)?;
            let file_write = store.prepare_write(
                file_key,
                LocalRecordPurpose::FileOperation,
                None,
                &file_op,
                entropy,
            )?;

            if let Some(mount) = &mount {
                let dir_grant_box = mount_grant.map(Box::new);
                let dir_intent = DirectoryWriteIntent::CreateEntry {
                    directory: mount.parent,
                    name: mount.name.clone(),
                    target,
                };
                DirectoryIntentService::check_access(
                    kernel,
                    caller,
                    &dir_intent,
                    dir_grant_box.as_deref(),
                )?;
                let (profile, parents, change) =
                    DirectoryIntentService::resolve(kernel, caller, &dir_intent, entropy)?;
                let dir_plan = kernel.plan_directory_change_with_grant(
                    caller,
                    mount.parent,
                    profile,
                    parents,
                    change,
                    dir_grant_box.clone(),
                )?;
                let dir_fixed = dir_plan.fact().clone();
                kernel.check_directory_fact_context_with_grant(
                    caller,
                    &dir_fixed.context(),
                    dir_grant_box.as_deref(),
                )?;
                let dir_secret =
                    crate::facts::load_fact_secret(kernel, store, &dir_fixed.context())?;
                let mount_prepared = kernel.prepare_fixed_directory_admission(
                    caller,
                    &dir_fixed,
                    &dir_secret,
                    &signer,
                    entropy,
                )?;
                let dir_op = DirectoryOperation {
                    subject,
                    id: mount.operation,
                    intent: dir_intent,
                    fact: Some(dir_fixed),
                    candidate: Some(mount_prepared.fact().original().clone()),
                    committed: true,
                    write_grant: dir_grant_box,
                };
                let dir_key = DirectoryOperation::key(store, subject, mount.operation)?;
                let dir_write = store.prepare_write(
                    dir_key,
                    LocalRecordPurpose::DirectoryOperation,
                    None,
                    &dir_op,
                    entropy,
                )?;
                let status = dir_op.status(RecordRevision::FIRST);
                let entry_id = status
                    .entry
                    .ok_or(ProductError::Intent(IntentError::InvalidOperation))?;
                let fact_id = status
                    .metadata
                    .ok_or(ProductError::Intent(IntentError::InvalidOperation))?;
                (
                    file_prepared,
                    file_write,
                    Some(mount_prepared),
                    Some(dir_write),
                    Some((entry_id, fact_id)),
                )
            } else {
                (file_prepared, file_write, None, None, None)
            }
        };

        let mut prepared_admissions = vec![file_prepared];
        let mut writes = vec![file_write];
        if let (Some(mp), Some(dw)) = (mount_prepared, dir_write) {
            prepared_admissions.push(mp);
            writes.push(dw);
        }
        let obj_refs: Vec<&CipherObjectV1> = cipher_objects.iter().collect();
        let admitted =
            session.commit_bundle(objects, &obj_refs, prepared_admissions, writes, entropy)?;
        let fact_id = admitted
            .first()
            .copied()
            .ok_or(ProductError::Intent(IntentError::InvalidOperation))?;
        let receipt = receipt_for_committed(session, caller, file_op_id, target, fact_id)?;
        return Ok((receipt, mount_ids));
    }

    if !has_import
        && let Some((file_op, _)) = existing_file
        && file_op.committed
    {
        let file_grant = session.resolve_needed_write_grant(caller, target)?;
        {
            let kernel = session.kernel()?;
            FileIntentService::check_access(
                kernel,
                caller,
                &file_op.intent,
                file_op.write_grant.as_deref(),
            )?;
            FileIntentService::check_result(kernel, caller, &file_op)?;
        }
        if file_op.write_grant.as_deref() != file_grant.as_ref()
            || !spec.matches_committed(&file_op.intent, target, bytes.len() as u64)
        {
            return Err(IntentError::OperationConflict.into());
        }
        let fact_id = file_op
            .candidate
            .as_ref()
            .ok_or(ProductError::Intent(IntentError::InvalidOperation))?
            .id();
        let receipt = receipt_for_committed(session, caller, file_op_id, target, fact_id)?;
        let mount_ids = if let Some(mount) = mount {
            let mount_grant = session
                .resolve_needed_write_grant(caller, mount.parent)?
                .map(Box::new);
            let mount_status = mount.directories.execute_with_stored_keys_with_grant(
                session,
                caller,
                mount.operation,
                DirectoryWriteIntent::CreateEntry {
                    directory: mount.parent,
                    name: mount.name,
                    target,
                },
                mount_grant,
                entropy,
            )?;
            Some((
                mount_status
                    .entry
                    .ok_or(ProductError::Intent(IntentError::InvalidOperation))?,
                mount_status
                    .metadata
                    .ok_or(ProductError::Intent(IntentError::InvalidOperation))?,
            ))
        } else {
            None
        };
        return Ok((receipt, mount_ids));
    }

    // Fallback to chunk-by-chunk durable FileImport for already-started partial
    // or conflicting resumable imports/operations.
    let (origin, profile, base, create_policy) = spec.fallback_parts();
    let receipt = write_whole_file_resumable(
        session,
        objects,
        caller,
        files,
        import,
        target,
        origin,
        profile,
        base,
        create_policy,
        bytes,
        entropy,
    )?;
    let mount_ids = if let Some(mount) = mount {
        let mount_grant = session
            .resolve_needed_write_grant(caller, mount.parent)?
            .map(Box::new);
        let mount_status = mount.directories.execute_with_stored_keys_with_grant(
            session,
            caller,
            mount.operation,
            DirectoryWriteIntent::CreateEntry {
                directory: mount.parent,
                name: mount.name,
                target,
            },
            mount_grant,
            entropy,
        )?;
        Some((
            mount_status
                .entry
                .ok_or(ProductError::Intent(IntentError::InvalidOperation))?,
            mount_status
                .metadata
                .ok_or(ProductError::Intent(IntentError::InvalidOperation))?,
        ))
    } else {
        None
    };
    Ok((receipt, mount_ids))
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit protocol/kernel parameters avoid transient parameter structs"
)]
fn write_whole_file_in_services<R: Repository>(
    session: &mut ResourceSession<R>,
    objects: &mut impl ObjectRepository,
    caller: &Caller,
    files: &mut FileIntentService,
    import: FileImportId,
    target: ResourceRef,
    profile: Option<ProtocolProfileId>,
    base: Option<FileVersionId>,
    create_policy: Option<ResourceWritePolicy>,
    bytes: &[u8],
    presealed: Option<SealedWholeFile>,
    entropy: &mut impl EntropySource,
) -> Result<FileSaveReceipt, ProductError> {
    let spec = match (profile, base) {
        (Some(profile), None) => WholeFileSpec::Create {
            profile,
            write_policy: create_policy.unwrap_or(ResourceWritePolicy::DomainEditors),
        },
        (None, Some(base)) => WholeFileSpec::Save { base },
        _ => return Err(ProductError::InvalidInput),
    };
    let (receipt, _) = commit_whole_file(
        session, objects, caller, files, import, target, spec, bytes, presealed, None, entropy,
    )?;
    Ok(receipt)
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit protocol/kernel parameters avoid transient parameter structs"
)]
fn write_whole_file_resumable<R: Repository>(
    session: &mut ResourceSession<R>,
    objects: &mut impl ObjectRepository,
    caller: &Caller,
    files: &mut FileIntentService,
    import: FileImportId,
    target: ResourceRef,
    origin: FileImportOrigin,
    profile: Option<ProtocolProfileId>,
    base: Option<FileVersionId>,
    create_policy: Option<ResourceWritePolicy>,
    bytes: &[u8],
    entropy: &mut impl EntropySource,
) -> Result<FileSaveReceipt, ProductError> {
    let work = session.kernel()?.open_local_work(caller)?;
    let handle = session
        .kernel()?
        .open_domain_index_handle(caller, target.domain)?;
    let index = session.load_domain_index_key(caller, &handle)?;
    let result = ingest_bytes_and_construct(
        session, objects, &work, import, target, origin, &index, bytes, entropy,
    )?;
    let content = FileContentRef::new(Arc::new(result.root))?;
    let intent = match (profile, base, result.status.origin) {
        (Some(profile), None, FileImportOrigin::Whole { base: None }) => FileWriteIntent::Create {
            target,
            profile,
            content,
            write_policy: create_policy.unwrap_or(ResourceWritePolicy::DomainEditors),
        },
        (None, Some(base), FileImportOrigin::Whole { base: Some(_) }) => FileWriteIntent::Save {
            target,
            base,
            content,
        },
        (None, None, FileImportOrigin::WholeMerge { parents }) => FileWriteIntent::Merge {
            target,
            parents,
            content,
        },
        _ => return Err(ProductError::InvalidInput),
    };
    commit_file_intent(
        session,
        objects,
        caller,
        files,
        OperationId::for_file_import(import),
        intent,
        entropy,
    )
}

fn commit_file_intent<R: Repository>(
    session: &mut ResourceSession<R>,
    objects: &mut impl ObjectRepository,
    caller: &Caller,
    files: &mut FileIntentService,
    operation: OperationId,
    intent: FileWriteIntent,
    entropy: &mut impl EntropySource,
) -> Result<FileSaveReceipt, ProductError> {
    let target = intent.target();
    let write_grant = session
        .resolve_needed_write_grant(caller, target)?
        .map(Box::new);
    let status =
        files.submit_with_grant(session, caller, operation, intent, write_grant, entropy)?;
    finish_file_intent_status(session, objects, caller, files, status, target, entropy)
}

fn finish_file_intent_status<R: Repository>(
    session: &mut ResourceSession<R>,
    objects: &mut impl ObjectRepository,
    caller: &Caller,
    files: &mut FileIntentService,
    status: crate::FileOperationStatus,
    target: ResourceRef,
    entropy: &mut impl EntropySource,
) -> Result<FileSaveReceipt, ProductError> {
    if status.stage == FileOperationStage::MetadataCommitted {
        let fact = status
            .metadata
            .ok_or(ProductError::Intent(IntentError::InvalidOperation))?;
        return receipt_for_committed(session, caller, status.id, target, fact);
    }
    if status.stage == FileOperationStage::Submitted {
        let _ = files.prepare(session, caller, status.id, entropy)?;
    }
    finalize_submitted_file_intent(session, objects, caller, files, status.id, target, entropy)
}

fn finalize_submitted_file_intent<R: Repository>(
    session: &mut ResourceSession<R>,
    objects: &mut impl ObjectRepository,
    caller: &Caller,
    files: &mut FileIntentService,
    operation: OperationId,
    target: ResourceRef,
    entropy: &mut impl EntropySource,
) -> Result<FileSaveReceipt, ProductError> {
    let subject = session.kernel()?.caller_subject(caller)?;
    let prepared = {
        let signer = session.local_device_key(subject)?;
        files.prepare_admission(session, caller, operation, &signer, entropy)?
    };
    let handle = session
        .kernel()?
        .open_domain_index_handle(caller, target.domain)?;
    let index = session.load_domain_index_key(caller, &handle)?;
    let mut validation =
        files.begin_file_commit(session, objects, caller, operation, prepared, &index)?;
    loop {
        match files.advance_file_commit(session, objects, caller, &mut validation) {
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(error) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "rollback cleanup while returning the primary commit-validation error"
                )]
                let _ = files.cancel_file_commit(session, validation);
                return Err(error.into());
            }
        }
    }
    let status = files.commit_validated_file(session, objects, caller, validation, entropy)?;
    let fact = status
        .metadata
        .ok_or(ProductError::Intent(IntentError::InvalidOperation))?;
    receipt_for_committed(session, caller, operation, target, fact)
}

fn receipt_for_committed<R: Repository>(
    session: &ResourceSession<R>,
    caller: &Caller,
    operation: OperationId,
    target: ResourceRef,
    fact: FactId,
) -> Result<FileSaveReceipt, ProductError> {
    let version = FileVersionId::from_fact_id(fact);
    let proofs = session.cached_resource_seal_proofs(target)?;
    let read = session.kernel()?.open_file_read(
        caller,
        FileReadRequest {
            target,
            version: fact,
            proofs: &proofs,
        },
    )?;
    let total_length = session.kernel()?.read_file_version(&read)?.content.length();
    let protection = session
        .file_protection_status(caller, target, version)?
        .phase;
    Ok(FileSaveReceipt {
        operation,
        target,
        version,
        total_length,
        protection,
    })
}

fn read_exact_file_version<R: Repository>(
    session: &mut ResourceSession<R>,
    objects: &mut impl ObjectRepository,
    caller: &Caller,
    target: ResourceRef,
    version: FileVersionId,
) -> Result<FileReadResult, ProductError> {
    let proofs = session.cached_resource_seal_proofs(target)?;
    let kernel = session.kernel()?;
    let read = kernel.open_file_read(
        caller,
        FileReadRequest {
            target,
            version: version.fact_id(),
            proofs: &proofs,
        },
    )?;
    let total_length = kernel.read_file_version(&read)?.content.length();
    let handle = kernel.open_domain_index_handle(caller, target.domain)?;
    let index = session.load_domain_index_key(caller, &handle)?;
    let bytes = read_range_into_vec(
        session,
        objects,
        caller,
        target,
        version,
        &index,
        0..total_length,
    )?;
    Ok(FileReadResult {
        target,
        version,
        total_length,
        bytes,
    })
}

fn read_range_into_vec<R: Repository>(
    session: &mut ResourceSession<R>,
    objects: &mut impl ObjectRepository,
    caller: &Caller,
    target: ResourceRef,
    version: FileVersionId,
    index: &DomainIndexKey,
    range: Range<u64>,
) -> Result<Vec<u8>, ProductError> {
    let capacity = usize::try_from(range.end.saturating_sub(range.start))
        .map_err(|_| ProductError::InvalidInput)?;
    let proofs = session.cached_resource_seal_proofs(target)?;
    let mut stream = session.open_file_range(
        objects,
        caller,
        FileReadRequest {
            target,
            version: version.fact_id(),
            proofs: &proofs,
        },
        index,
        range,
    )?;
    let mut out = Vec::with_capacity(capacity);
    loop {
        match session.read_file_range(objects, caller, &mut stream) {
            Ok(FileReadStep::Progress(_)) => {}
            Ok(FileReadStep::Fragment(fragment)) => out.extend_from_slice(fragment.as_bytes()),
            Ok(FileReadStep::Complete) => break,
            Err(error) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "rollback cleanup while returning the primary file-read error"
                )]
                let _ = session.cancel_file_range(stream);
                return Err(error.into());
            }
        }
    }
    session.finish_file_range(objects, caller, stream)?;
    Ok(out)
}
