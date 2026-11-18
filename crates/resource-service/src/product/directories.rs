use resource_core::files::DirectoryView;
use resource_core::repository::{InstallationRepository, ObjectRepository};
use resource_core::{Caller, Kernel, RuleError};
use resource_crypto::EntropySource;
use resource_types::{
    CanonicalSet, EntryId, EntryName, FactId, OperationId, ProtocolProfileId, ResourceRef, SpaceId,
};

use crate::directories::DirectoryWriteIntent;
use crate::{DirectoryEditBasis, IntentError};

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
    pub target: ResourceRef,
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
        self.with_services(|session, _, caller, _, directories| {
            let status = directories.execute_with_stored_keys(
                session,
                caller,
                operation,
                DirectoryWriteIntent::Initialize {
                    target: directory,
                    profile,
                },
                entropy,
            )?;
            status
                .metadata
                .ok_or(ProductError::Intent(IntentError::InvalidOperation))
        })
    }

    pub fn list_directory(
        &mut self,
        directory: ResourceRef,
    ) -> Result<DirectoryListing, ProductError> {
        self.with_session_and_objects(|session, _, caller| {
            let (view, tips) = snapshot(session.kernel()?, caller, directory)?;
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
            let entries = view
                .entries()
                .iter()
                .map(|entry| DirectoryEntrySummary {
                    id: entry.id(),
                    creation: entry.creation(),
                    target: entry.target(),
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
                })
                .collect();
            Ok(DirectoryListing {
                directory,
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
            let status = directories.execute_with_stored_keys(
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
            let status = directories.execute_with_stored_keys(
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
            let status = directories.execute_with_stored_keys(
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
            let status = directories.execute_with_stored_keys(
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
            let status = directories.execute_with_stored_keys(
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
            let status = directories.execute_with_stored_keys(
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
                        let kernel = session.kernel()?;
                        kernel
                            .authority(source_directory.domain)?
                            .can_edit(subject.user)?;
                        kernel
                            .authority(destination_directory.domain)?
                            .can_edit(subject.user)?;
                        kernel.open_read(
                            caller,
                            destination_directory.domain,
                            destination_directory.resource,
                            &[],
                        )?;
                        let (view, tips) = snapshot(kernel, caller, source_directory)?;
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
                let status = directories.execute_with_stored_keys(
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
                let status = directories.execute_with_stored_keys(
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

fn snapshot(
    kernel: &Kernel,
    caller: &Caller,
    directory: ResourceRef,
) -> Result<(DirectoryView, CanonicalSet<FactId>), ProductError> {
    let handle = kernel.open_read(caller, directory.domain, directory.resource, &[])?;
    Ok((
        kernel.directory_view(&handle)?,
        kernel.directory_tips(&handle)?,
    ))
}
