use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::sync::Arc;

use protocol_crypto::{DomainIndexKey, EntropySource};
use protocol_types::seal::HistorySealIndex;
use protocol_types::{
    AccessDomainId, CanonicalSet, EntryId, EntryName, FactId, FileImportId, FileVersionId,
    IntentNonce, OperationId, ProtocolProfileId, ResourceId, ResourceRef, ResourceWritePolicy,
    UserId,
};
use replica_kernel::authority::Role;
use replica_kernel::files::{FileContentRef, ResourceMetadata};
use replica_kernel::repository::{InstallationRepository, ObjectRepository, Repository};
use replica_kernel::{Caller, FileReadRequest, LocalWorkHandle, RuleError, Subject};

use crate::directories::DirectoryWriteIntent;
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

    #[expect(clippy::too_many_arguments)]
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

    #[expect(clippy::too_many_arguments)]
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
        if target.domain != parent.domain || target == parent {
            return Err(ProductError::InvalidInput);
        }
        self.with_services(|session, objects, caller, files, directories| {
            let parent_policy =
                super::directories::validate_writable_parent_directory(session, caller, parent)?;
            let child_policy = write_policy.unwrap_or(parent_policy);
            let receipt = write_whole_file_in_services(
                session,
                objects,
                caller,
                files,
                import,
                target,
                Some(profile),
                None,
                Some(child_policy),
                bytes,
                entropy,
            )?;
            let mount_grant = session
                .resolve_needed_write_grant(caller, parent)?
                .map(Box::new);
            let mount_status = directories.execute_with_stored_keys_with_grant(
                session,
                caller,
                mount_operation,
                DirectoryWriteIntent::CreateEntry {
                    directory: parent,
                    name,
                    target,
                },
                mount_grant,
                entropy,
            )?;
            let entry = mount_status
                .entry
                .ok_or(ProductError::Intent(IntentError::InvalidOperation))?;
            let mount_fact = mount_status
                .metadata
                .ok_or(ProductError::Intent(IntentError::InvalidOperation))?;
            Ok((receipt, entry, mount_fact))
        })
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

    pub fn create_file_with_policy(
        &mut self,
        import: FileImportId,
        target: ResourceRef,
        profile: ProtocolProfileId,
        write_policy: ResourceWritePolicy,
        bytes: &[u8],
        entropy: &mut impl EntropySource,
    ) -> Result<FileSaveReceipt, ProductError> {
        self.write_whole_file(
            import,
            target,
            Some(profile),
            None,
            Some(write_policy),
            bytes,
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
        self.write_whole_file(import, target, None, Some(base), None, bytes, entropy)
    }

    pub fn merge_file(
        &mut self,
        import: FileImportId,
        target: ResourceRef,
        parents: Vec<FileVersionId>,
        bytes: &[u8],
        entropy: &mut impl EntropySource,
    ) -> Result<FileSaveReceipt, ProductError> {
        if parents.is_empty() {
            return Err(ProductError::InvalidInput);
        }
        let parents = CanonicalSet::new(parents);
        self.with_services(|session, objects, caller, files, _| {
            let work = session.kernel()?.open_local_work(caller)?;
            let handle = session
                .kernel()?
                .open_domain_index_handle(caller, target.domain)?;
            let index = session.load_domain_index_key(caller, &handle)?;
            let result = ingest_bytes_and_construct(
                session,
                objects,
                &work,
                import,
                target,
                FileImportOrigin::WholeMerge {
                    parents: parents.clone(),
                },
                &index,
                bytes,
                entropy,
            )?;
            let content = FileContentRef::new(Arc::new(result.root))?;
            let intent = FileWriteIntent::Merge {
                target,
                parents,
                content,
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

    #[expect(clippy::too_many_arguments)]
    fn write_whole_file(
        &mut self,
        import: FileImportId,
        target: ResourceRef,
        profile: Option<ProtocolProfileId>,
        base: Option<FileVersionId>,
        create_policy: Option<ResourceWritePolicy>,
        bytes: &[u8],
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

    #[expect(clippy::too_many_arguments)]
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

#[expect(clippy::too_many_arguments)]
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

fn set_domain_member_only<R: Repository>(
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

#[expect(clippy::too_many_arguments)]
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
                            let _ = session.cancel_file_range(stream);
                            return Err(error);
                        }
                    }
                    Ok(FileReadStep::Complete) => break,
                    Err(error) => {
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

#[expect(clippy::too_many_arguments)]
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

#[expect(clippy::too_many_arguments)]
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
    entropy: &mut impl EntropySource,
) -> Result<FileSaveReceipt, ProductError> {
    let work = session.kernel()?.open_local_work(caller)?;
    let handle = session
        .kernel()?
        .open_domain_index_handle(caller, target.domain)?;
    let index = session.load_domain_index_key(caller, &handle)?;
    let result = ingest_bytes_and_construct(
        session,
        objects,
        &work,
        import,
        target,
        FileImportOrigin::Whole { base },
        &index,
        bytes,
        entropy,
    )?;
    let content = FileContentRef::new(Arc::new(result.root))?;
    let intent = match (profile, base) {
        (Some(profile), None) => FileWriteIntent::Create {
            target,
            profile,
            content,
            write_policy: create_policy.unwrap_or(ResourceWritePolicy::DomainEditors),
        },
        (None, Some(base)) => FileWriteIntent::Save {
            target,
            base,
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
                let _ = session.cancel_file_range(stream);
                return Err(error.into());
            }
        }
    }
    session.finish_file_range(objects, caller, stream)?;
    Ok(out)
}
