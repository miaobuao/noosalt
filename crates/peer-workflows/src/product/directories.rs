use std::collections::BTreeMap;

use protocol_crypto::EntropySource;
use protocol_types::{
    CanonicalSet, EntryId, EntryName, FactId, OperationId, ProtocolProfileId, ResourceKind,
    ResourceRef, ResourceWritePolicy, SpaceId, UserId,
};
use replica_kernel::files::DirectoryView;
use replica_kernel::repository::{InstallationRepository, ObjectRepository, Repository};
use replica_kernel::{Caller, RuleError};

use crate::ResourceSession;
use crate::directories::DirectoryWriteIntent;
use crate::{DirectoryEditBasis, DirectoryIntentService, IntentError};

use super::workflow::{MoveEntryWorkflow, ProductOperation, ProductWorkflowState};
use super::{Host, ProductError};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectoryNameVersion {
    pub fact: FactId,
    pub name: EntryName,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpaceHeaderSummary {
    pub space: SpaceId,
    pub genesis: FactId,
    pub names: Vec<DirectoryNameVersion>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectoryEntrySummary {
    pub id: EntryId,
    pub creation: FactId,
    pub creator: UserId,
    pub target: ResourceRef,
    pub kind: Option<ResourceKind>,
    pub write_policy: Option<ResourceWritePolicy>,
    pub names: Vec<DirectoryNameVersion>,
    pub removed_names: Vec<DirectoryNameVersion>,
}

impl DirectoryEntrySummary {
    pub fn is_removed(&self) -> bool {
        self.names.is_empty()
    }

    pub fn observed_versions(&self) -> CanonicalSet<FactId> {
        CanonicalSet::new(self.names.iter().map(|version| version.fact).collect())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectoryListing {
    pub directory: ResourceRef,
    pub write_policy: ResourceWritePolicy,
    pub creator: Option<UserId>,
    pub space: Option<SpaceHeaderSummary>,
    pub tips: CanonicalSet<FactId>,
    pub entries: Vec<DirectoryEntrySummary>,
}

impl<R: InstallationRepository, O: ObjectRepository> Host<R, O> {
    pub fn create_directory(
        &mut self,
        operation: OperationId,
        directory: ResourceRef,
        profile: ProtocolProfileId,
        entropy: &mut impl EntropySource,
    ) -> Result<FactId, ProductError> {
        self.create_directory_with_policy(
            operation,
            directory,
            profile,
            ResourceWritePolicy::DomainEditors,
            entropy,
        )
    }

    pub fn create_directory_with_policy(
        &mut self,
        operation: OperationId,
        directory: ResourceRef,
        profile: ProtocolProfileId,
        write_policy: ResourceWritePolicy,
        entropy: &mut impl EntropySource,
    ) -> Result<FactId, ProductError> {
        self.with_services(|session, _, caller, _, directories| {
            let status = execute_dir_with_grant(
                directories,
                session,
                caller,
                operation,
                DirectoryWriteIntent::Initialize {
                    target: directory,
                    profile,
                    write_policy,
                },
                entropy,
            )?;
            status
                .metadata
                .ok_or(ProductError::Intent(IntentError::InvalidOperation))
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn create_mounted_directory(
        &mut self,
        create_operation: OperationId,
        mount_operation: OperationId,
        parent: ResourceRef,
        name: EntryName,
        child: ResourceRef,
        profile: ProtocolProfileId,
        entropy: &mut impl EntropySource,
    ) -> Result<(EntryId, FactId, FactId), ProductError> {
        self.create_mounted_directory_with_policy(
            create_operation,
            mount_operation,
            parent,
            name,
            child,
            profile,
            None,
            entropy,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
    pub fn create_mounted_directory_with_policy(
        &mut self,
        create_operation: OperationId,
        mount_operation: OperationId,
        parent: ResourceRef,
        name: EntryName,
        child: ResourceRef,
        profile: ProtocolProfileId,
        write_policy: Option<ResourceWritePolicy>,
        entropy: &mut impl EntropySource,
    ) -> Result<(EntryId, FactId, FactId), ProductError> {
        if child.domain != parent.domain || child == parent {
            return Err(ProductError::InvalidInput);
        }
        self.with_services(|session, _, caller, _, directories| {
            let parent_policy = validate_writable_parent_directory(session, caller, parent)?;
            let child_policy = write_policy.unwrap_or(parent_policy);
            let create_status = execute_dir_with_grant(
                directories,
                session,
                caller,
                create_operation,
                DirectoryWriteIntent::Initialize {
                    target: child,
                    profile,
                    write_policy: child_policy,
                },
                entropy,
            )?;
            let child_fact = create_status
                .metadata
                .ok_or(ProductError::Intent(IntentError::InvalidOperation))?;
            let mount_status = execute_dir_with_grant(
                directories,
                session,
                caller,
                mount_operation,
                DirectoryWriteIntent::CreateEntry {
                    directory: parent,
                    name,
                    target: child,
                },
                entropy,
            )?;
            let entry = mount_status
                .entry
                .ok_or(ProductError::Intent(IntentError::InvalidOperation))?;
            let mount_fact = mount_status
                .metadata
                .ok_or(ProductError::Intent(IntentError::InvalidOperation))?;
            Ok((entry, child_fact, mount_fact))
        })
    }

    pub fn list_directory(
        &mut self,
        directory: ResourceRef,
    ) -> Result<DirectoryListing, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let (view, tips) = snapshot(session, caller, directory)?;
            if tips.as_slice().is_empty() {
                return Err(ProductError::MissingEntry);
            }
            let space = view.space().map(|header| SpaceHeaderSummary {
                space: header.space(),
                genesis: header.genesis(),
                names: header
                    .names()
                    .iter()
                    .map(|(fact, name)| DirectoryNameVersion {
                        fact: *fact,
                        name: name.clone(),
                    })
                    .collect(),
            });
            let kernel = session.kernel()?;
            let mut domain_contexts = BTreeMap::new();
            let mut target_metas = BTreeMap::new();
            let mut entries = Vec::with_capacity(view.entries().len());
            for entry in view.entries() {
                let target = entry.target();
                let (kind, write_policy) = *target_metas
                    .entry((target.domain, target.resource))
                    .or_insert_with(|| {
                        let ctx = domain_contexts.entry(target.domain).or_insert_with(|| {
                            session.cached_seal_context(target.domain).ok().flatten()
                        });
                        let proofs = ctx
                            .as_ref()
                            .map(|c| c.cached_for_resource(target.resource))
                            .unwrap_or_default();
                        match kernel.open_read(caller, target.domain, target.resource, &proofs) {
                            Ok(handle) => (
                                kernel.resource_kind(&handle).ok().flatten(),
                                kernel
                                    .resource_write_policy(&handle)
                                    .ok()
                                    .flatten()
                                    .map(|(policy, _)| policy),
                            ),
                            Err(_) => (None, None),
                        }
                    });
                entries.push(DirectoryEntrySummary {
                    id: entry.id(),
                    creation: entry.creation(),
                    creator: entry.creator(),
                    target,
                    kind,
                    write_policy,
                    names: entry
                        .versions()
                        .iter()
                        .map(|(fact, name)| DirectoryNameVersion {
                            fact: *fact,
                            name: name.clone(),
                        })
                        .collect(),
                    removed_names: entry
                        .removed_names()
                        .iter()
                        .map(|(fact, name)| DirectoryNameVersion {
                            fact: *fact,
                            name: name.clone(),
                        })
                        .collect(),
                });
            }
            Ok(DirectoryListing {
                directory,
                write_policy: view.write_policy(),
                creator: view.creator(),
                space,
                tips,
                entries,
            })
        })
    }

    pub fn add_directory_entry(
        &mut self,
        operation: OperationId,
        directory: ResourceRef,
        name: EntryName,
        target: ResourceRef,
        entropy: &mut impl EntropySource,
    ) -> Result<(EntryId, FactId), ProductError> {
        self.with_services(|session, _, caller, _, directories| {
            let status = execute_dir_with_grant(
                directories,
                session,
                caller,
                operation,
                DirectoryWriteIntent::CreateEntry {
                    directory,
                    name,
                    target,
                },
                entropy,
            )?;
            Ok((
                status
                    .entry
                    .ok_or(ProductError::Intent(IntentError::InvalidOperation))?,
                status
                    .metadata
                    .ok_or(ProductError::Intent(IntentError::InvalidOperation))?,
            ))
        })
    }

    pub fn rename_directory_entry(
        &mut self,
        operation: OperationId,
        directory: ResourceRef,
        entry: EntryId,
        name: EntryName,
        entropy: &mut impl EntropySource,
    ) -> Result<FactId, ProductError> {
        self.with_services(|session, _, caller, _, directories| {
            let status = execute_dir_with_grant(
                directories,
                session,
                caller,
                operation,
                DirectoryWriteIntent::RenameEntry {
                    directory,
                    entry,
                    name,
                    basis: None,
                },
                entropy,
            )?;
            status
                .metadata
                .ok_or(ProductError::Intent(IntentError::InvalidOperation))
        })
    }

    pub fn rename_directory_entry_at(
        &mut self,
        operation: OperationId,
        directory: ResourceRef,
        entry: EntryId,
        name: EntryName,
        basis: DirectoryEditBasis,
        entropy: &mut impl EntropySource,
    ) -> Result<FactId, ProductError> {
        self.with_services(|session, _, caller, _, directories| {
            let status = execute_dir_with_grant(
                directories,
                session,
                caller,
                operation,
                DirectoryWriteIntent::RenameEntry {
                    directory,
                    entry,
                    name,
                    basis: Some(basis),
                },
                entropy,
            )?;
            status
                .metadata
                .ok_or(ProductError::Intent(IntentError::InvalidOperation))
        })
    }

    pub fn remove_directory_entry(
        &mut self,
        operation: OperationId,
        directory: ResourceRef,
        entry: EntryId,
        entropy: &mut impl EntropySource,
    ) -> Result<FactId, ProductError> {
        self.with_services(|session, _, caller, _, directories| {
            let status = execute_dir_with_grant(
                directories,
                session,
                caller,
                operation,
                DirectoryWriteIntent::RemoveEntry {
                    directory,
                    entry,
                    basis: None,
                },
                entropy,
            )?;
            status
                .metadata
                .ok_or(ProductError::Intent(IntentError::InvalidOperation))
        })
    }

    pub fn remove_directory_entry_at(
        &mut self,
        operation: OperationId,
        directory: ResourceRef,
        entry: EntryId,
        basis: DirectoryEditBasis,
        entropy: &mut impl EntropySource,
    ) -> Result<FactId, ProductError> {
        self.with_services(|session, _, caller, _, directories| {
            let status = execute_dir_with_grant(
                directories,
                session,
                caller,
                operation,
                DirectoryWriteIntent::RemoveEntry {
                    directory,
                    entry,
                    basis: Some(basis),
                },
                entropy,
            )?;
            status
                .metadata
                .ok_or(ProductError::Intent(IntentError::InvalidOperation))
        })
    }

    pub fn restore_directory_entry(
        &mut self,
        operation: OperationId,
        directory: ResourceRef,
        entry: EntryId,
        name: Option<EntryName>,
        entropy: &mut impl EntropySource,
    ) -> Result<(EntryId, FactId), ProductError> {
        self.with_services(|session, _, caller, _, directories| {
            let status = execute_dir_with_grant(
                directories,
                session,
                caller,
                operation,
                DirectoryWriteIntent::RestoreEntry {
                    directory,
                    entry,
                    name,
                },
                entropy,
            )?;
            Ok((
                status
                    .entry
                    .ok_or(ProductError::Intent(IntentError::InvalidOperation))?,
                status
                    .metadata
                    .ok_or(ProductError::Intent(IntentError::InvalidOperation))?,
            ))
        })
    }

    pub fn move_directory_entry(
        &mut self,
        operation: OperationId,
        source_directory: ResourceRef,
        entry: EntryId,
        destination_directory: ResourceRef,
        new_name: Option<EntryName>,
        entropy: &mut impl EntropySource,
    ) -> Result<(EntryId, FactId, FactId), ProductError> {
        self.with_services(|session, _, caller, _, directories| {
            let subject = session.kernel()?.caller_subject(caller)?;
            let (mut workflow, mut record) =
                match ProductOperation::load(session, subject, operation)? {
                    Some((op, record)) => {
                        let ProductWorkflowState::MoveEntry(ref state) = op.state else {
                            return Err(IntentError::OperationConflict.into());
                        };
                        if state.source_directory != source_directory
                            || state.entry != entry
                            || state.destination_directory != destination_directory
                            || state.requested_name != new_name
                        {
                            return Err(IntentError::OperationConflict.into());
                        }
                        if let (Some(created_entry), Some(create_fact), Some(remove_fact)) =
                            (state.created_entry, state.create_fact, state.remove_fact)
                        {
                            return Ok((created_entry, create_fact, remove_fact));
                        }
                        (op, Some(record))
                    }
                    None => {
                        let destination_proofs =
                            session.cached_resource_seal_proofs(destination_directory)?;
                        let kernel = session.kernel()?;
                        if kernel
                            .authority(source_directory.domain)?
                            .can_edit(subject.user)
                            .is_err()
                            && session
                                .resolve_write_grant_for(caller, source_directory)?
                                .is_none()
                        {
                            return Err(RuleError::NotAuthorized.into());
                        }
                        if kernel
                            .authority(destination_directory.domain)?
                            .can_edit(subject.user)
                            .is_err()
                            && session
                                .resolve_write_grant_for(caller, destination_directory)?
                                .is_none()
                        {
                            return Err(RuleError::NotAuthorized.into());
                        }
                        kernel.open_read(
                            caller,
                            destination_directory.domain,
                            destination_directory.resource,
                            &destination_proofs,
                        )?;
                        let (view, tips) = snapshot(session, caller, source_directory)?;
                        let current = view.entry(entry)?.ok_or(ProductError::MissingEntry)?;
                        if current.is_removed() {
                            return Err(ProductError::MissingEntry);
                        }
                        let resolved_name = match new_name.clone() {
                            Some(name) => name,
                            None => {
                                let mut names = current.versions().values();
                                let Some(only) = names.next() else {
                                    return Err(ProductError::MissingEntry);
                                };
                                if names.next().is_some() {
                                    return Err(RuleError::AmbiguousEntry.into());
                                }
                                only.clone()
                            }
                        };
                        let source_basis = DirectoryEditBasis {
                            parents: tips,
                            observed: CanonicalSet::new(
                                current.versions().keys().copied().collect(),
                            ),
                        };
                        let op = ProductOperation {
                            subject,
                            id: operation,
                            state: ProductWorkflowState::MoveEntry(Box::new(MoveEntryWorkflow {
                                source_directory,
                                entry,
                                destination_directory,
                                requested_name: new_name,
                                resolved_name,
                                target: current.target(),
                                source_basis,
                                created_entry: None,
                                create_fact: None,
                                remove_fact: None,
                            })),
                        };
                        op.save(session, None, entropy)?;
                        let (_, stored) = ProductOperation::load(session, subject, operation)?
                            .ok_or(IntentError::InvalidOperation)?;
                        (op, Some(stored))
                    }
                };

            let ProductWorkflowState::MoveEntry(state) = workflow.state.clone() else {
                unreachable!();
            };

            if state.create_fact.is_none() {
                let status = execute_dir_with_grant(
                    directories,
                    session,
                    caller,
                    OperationId::for_workflow_step(operation, 0),
                    DirectoryWriteIntent::CreateEntry {
                        directory: state.destination_directory,
                        name: state.resolved_name.clone(),
                        target: state.target,
                    },
                    entropy,
                )?;
                let created_entry = status
                    .entry
                    .ok_or(ProductError::Intent(IntentError::InvalidOperation))?;
                let create_fact = status
                    .metadata
                    .ok_or(ProductError::Intent(IntentError::InvalidOperation))?;
                if let ProductWorkflowState::MoveEntry(ref mut s) = workflow.state {
                    s.created_entry = Some(created_entry);
                    s.create_fact = Some(create_fact);
                }
                let rev = workflow.save(session, record.take().map(|r| r.revision), entropy)?;
                let (_, stored) = ProductOperation::load(session, subject, operation)?
                    .ok_or(IntentError::InvalidOperation)?;
                debug_assert_eq!(stored.revision, rev);
                record = Some(stored);
            }

            let ProductWorkflowState::MoveEntry(state) = workflow.state.clone() else {
                unreachable!();
            };
            let created_entry = state
                .created_entry
                .ok_or(ProductError::Intent(IntentError::InvalidOperation))?;
            let create_fact = state
                .create_fact
                .ok_or(ProductError::Intent(IntentError::InvalidOperation))?;

            let remove_fact = if let Some(remove_fact) = state.remove_fact {
                remove_fact
            } else {
                let status = execute_dir_with_grant(
                    directories,
                    session,
                    caller,
                    OperationId::for_workflow_step(operation, 1),
                    DirectoryWriteIntent::RemoveEntry {
                        directory: state.source_directory,
                        entry: state.entry,
                        basis: Some(state.source_basis.clone()),
                    },
                    entropy,
                )?;
                let remove_fact = status
                    .metadata
                    .ok_or(ProductError::Intent(IntentError::InvalidOperation))?;
                if let ProductWorkflowState::MoveEntry(ref mut s) = workflow.state {
                    s.remove_fact = Some(remove_fact);
                }
                workflow.save(session, record.take().map(|r| r.revision), entropy)?;
                remove_fact
            };

            Ok((created_entry, create_fact, remove_fact))
        })
    }
}

pub(super) fn execute_dir_with_grant<R: Repository>(
    directories: &DirectoryIntentService,
    session: &mut ResourceSession<R>,
    caller: &Caller,
    operation: OperationId,
    intent: DirectoryWriteIntent,
    entropy: &mut impl EntropySource,
) -> Result<crate::DirectoryOperationStatus, ProductError> {
    let write_grant = session
        .resolve_needed_write_grant(caller, intent.target())?
        .map(Box::new);
    Ok(directories.execute_with_stored_keys_with_grant(
        session,
        caller,
        operation,
        intent,
        write_grant,
        entropy,
    )?)
}

pub(super) fn validate_writable_parent_directory<R: Repository>(
    session: &ResourceSession<R>,
    caller: &Caller,
    parent: ResourceRef,
) -> Result<ResourceWritePolicy, ProductError> {
    let kernel = session.kernel()?;
    let subject = kernel.caller_subject(caller)?;
    let authority = kernel.authority(parent.domain)?;
    let role = authority.member_role(subject.user)?;
    let _ = kernel.open_phase_secret_handle(caller, parent.domain)?;
    let _ = session.local_device_key(subject)?;
    let handle = kernel.open_read(caller, parent.domain, parent.resource, &[])?;
    let (view, tips) = kernel.directory_snapshot(&handle)?;
    if tips.as_slice().is_empty() {
        return Err(RuleError::InvalidDirectoryMetadata.into());
    }
    let policy = view.write_policy();
    let direct_allowed = match role {
        Some(role) if role.is_manager_or_owner() => true,
        Some(role) if role.can_edit() => match policy {
            ResourceWritePolicy::DomainEditors | ResourceWritePolicy::AuthorOnly => true,
            ResourceWritePolicy::ManagersOnly => false,
            ResourceWritePolicy::Group(group) => authority
                .groups()?
                .get(&group)
                .is_some_and(|members| members.contains(&subject.user)),
        },
        _ => false,
    };
    if !direct_allowed && session.resolve_write_grant_for(caller, parent)?.is_none() {
        return Err(RuleError::NotAuthorized.into());
    }
    Ok(policy)
}

fn snapshot<R: Repository>(
    session: &ResourceSession<R>,
    caller: &Caller,
    directory: ResourceRef,
) -> Result<(DirectoryView, CanonicalSet<FactId>), ProductError> {
    let proofs = session.cached_resource_seal_proofs(directory)?;
    let kernel = session.kernel()?;
    let handle = kernel.open_read(caller, directory.domain, directory.resource, &proofs)?;
    Ok(kernel.directory_snapshot(&handle)?)
}
