use std::collections::{BTreeMap, BTreeSet};

use peer_workflows::product::{
    BatchFileMetaEntry, DirectoryListing, DomainSummary, FileHistoryListing, FileReadResult,
    FileSaveReceipt, SpaceSummary,
};
use peer_workflows::{IntentError, ProductError};
use protocol_types::{
    AccessDomainId, EntryId, EntryName, FactId, FileImportId, FileVersionId, OperationId,
    ResourceKind, ResourceRef, ResourceWritePolicy, SpaceId, UserId,
};
use replica_kernel::RuleError;
use replica_kernel::authority::Role;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};

use super::RuntimeHandle;
use super::state::RuntimeState;
use super::types::RuntimeError;
#[cfg(target_arch = "wasm32")]
use super::web_storage::{read_file_range_streaming, with_web_object_prefetch};
use crate::cursor::ProductEvent;
use crate::gossip::SyncHintKind;

impl<R: InstallationRepository + Send + 'static, O: ObjectRepository + Send + 'static>
    RuntimeHandle<R, O>
{
    pub fn create_space(
        &self,
        operation: OperationId,
        space: SpaceId,
        name: EntryName,
    ) -> Result<SpaceSummary, RuntimeError> {
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let summary = host.create_space(operation, space, profile, name, entropy)?;
            events.append(ProductEvent::OperationUpdated {
                operation,
                domain: Some(summary.default_domain),
                space: Some(summary.space),
                resource: Some(summary.space.root_ref()),
            });
            events.append(ProductEvent::SpaceChanged {
                space: summary.space,
                domain: summary.default_domain,
            });
            Ok(summary)
        })?;
        self.inner.reconcile_gossip_topics();
        self.inner.notify_user_gossip();
        self.inner.notify_domain_gossip(
            out.default_domain,
            SyncHintKind::SpaceInitialized(out.space),
        );
        Ok(out)
    }

    pub fn ensure_personal_space(&self, name: EntryName) -> Result<SpaceSummary, RuntimeError> {
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let summary = host.ensure_personal_space(profile, name, entropy)?;
            events.append(ProductEvent::SpaceChanged {
                space: summary.space,
                domain: summary.default_domain,
            });
            Ok(summary)
        })?;
        self.inner.reconcile_gossip_topics();
        self.inner.notify_user_gossip();
        self.inner.notify_domain_gossip(
            out.default_domain,
            SyncHintKind::SpaceInitialized(out.space),
        );
        Ok(out)
    }

    pub fn list_spaces(&self) -> Result<Vec<SpaceSummary>, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.list_spaces()?))
    }

    pub async fn list_spaces_committed(&self) -> Result<Vec<SpaceSummary>, RuntimeError> {
        self.inner
            .with_committed_state_blocking(|state| Ok(state.host_mut()?.list_spaces()?))
            .await
    }

    pub fn create_domain(
        &self,
        operation: OperationId,
        domain: AccessDomainId,
    ) -> Result<DomainSummary, RuntimeError> {
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let summary = host.create_domain(operation, domain, profile, entropy)?;
            events.append(ProductEvent::OperationUpdated {
                operation,
                domain: Some(summary.domain),
                space: None,
                resource: None,
            });
            events.append(ProductEvent::DomainConverged {
                domain: summary.domain,
                deferred_seals: Vec::new(),
            });
            Ok(summary)
        })?;
        self.inner.reconcile_gossip_topics();
        self.inner.notify_user_gossip();
        self.inner
            .notify_domain_gossip(out.domain, SyncHintKind::DomainControlUpdated);
        Ok(out)
    }

    pub fn domain_summary(&self, domain: AccessDomainId) -> Result<DomainSummary, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.domain_summary(domain)?))
    }

    pub async fn domain_summary_committed(
        &self,
        domain: AccessDomainId,
    ) -> Result<DomainSummary, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                Ok(state.host_mut()?.domain_summary(domain)?)
            })
            .await
    }

    pub async fn domain_members_committed(
        &self,
        domain: AccessDomainId,
    ) -> Result<(UserId, BTreeMap<UserId, Role>), RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                Ok(state.host_mut()?.domain_members(domain)?)
            })
            .await
    }

    pub fn create_directory(
        &self,
        operation: OperationId,
        directory: ResourceRef,
    ) -> Result<FactId, RuntimeError> {
        self.create_directory_with_policy(operation, directory, ResourceWritePolicy::DomainEditors)
    }

    pub fn create_directory_with_policy(
        &self,
        operation: OperationId,
        directory: ResourceRef,
        write_policy: ResourceWritePolicy,
    ) -> Result<FactId, RuntimeError> {
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let fact = host.create_directory_with_policy(
                operation,
                directory,
                profile,
                write_policy,
                entropy,
            )?;
            events.append(ProductEvent::OperationUpdated {
                operation,
                domain: Some(directory.domain),
                space: None,
                resource: Some(directory),
            });
            events.append(ProductEvent::ResourceUpdated {
                target: directory,
                version: Some(fact),
            });
            Ok(fact)
        })?;
        self.inner.notify_domain_gossip(
            directory.domain,
            SyncHintKind::ResourcesUpdated(vec![(directory.resource, ResourceKind::Directory)]),
        );
        Ok(out)
    }

    pub fn create_mounted_directory(
        &self,
        create_operation: OperationId,
        mount_operation: OperationId,
        parent: ResourceRef,
        name: EntryName,
        child: ResourceRef,
    ) -> Result<(EntryId, FactId, FactId), RuntimeError> {
        self.create_mounted_directory_with_policy(
            create_operation,
            mount_operation,
            parent,
            name,
            child,
            None,
        )
    }

    pub fn create_mounted_directory_with_policy(
        &self,
        create_operation: OperationId,
        mount_operation: OperationId,
        parent: ResourceRef,
        name: EntryName,
        child: ResourceRef,
        write_policy: Option<ResourceWritePolicy>,
    ) -> Result<(EntryId, FactId, FactId), RuntimeError> {
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let (entry, child_fact, mount_fact) = host.create_mounted_directory_with_policy(
                create_operation,
                mount_operation,
                parent,
                name,
                child,
                profile,
                write_policy,
                entropy,
            )?;
            events.append(ProductEvent::OperationUpdated {
                operation: create_operation,
                domain: Some(child.domain),
                space: None,
                resource: Some(child),
            });
            events.append(ProductEvent::OperationUpdated {
                operation: mount_operation,
                domain: Some(parent.domain),
                space: None,
                resource: Some(parent),
            });
            events.append(ProductEvent::ResourceUpdated {
                target: child,
                version: Some(child_fact),
            });
            events.append(ProductEvent::ResourceUpdated {
                target: parent,
                version: Some(mount_fact),
            });
            Ok((entry, child_fact, mount_fact))
        })?;
        if child.domain == parent.domain {
            self.inner.notify_domain_gossip(
                parent.domain,
                SyncHintKind::ResourcesUpdated(vec![
                    (child.resource, ResourceKind::Directory),
                    (parent.resource, ResourceKind::Directory),
                ]),
            );
        } else {
            self.inner.notify_domain_gossip(
                child.domain,
                SyncHintKind::ResourcesUpdated(vec![(child.resource, ResourceKind::Directory)]),
            );
            self.inner.notify_domain_gossip(
                parent.domain,
                SyncHintKind::ResourcesUpdated(vec![(parent.resource, ResourceKind::Directory)]),
            );
        }
        Ok(out)
    }

    pub fn list_directory(&self, directory: ResourceRef) -> Result<DirectoryListing, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.list_directory(directory)?))
    }

    pub async fn list_directory_committed(
        &self,
        directory: ResourceRef,
    ) -> Result<DirectoryListing, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                Ok(state.host_mut()?.list_directory(directory)?)
            })
            .await
    }

    pub fn add_directory_entry(
        &self,
        operation: OperationId,
        directory: ResourceRef,
        name: EntryName,
        target: ResourceRef,
    ) -> Result<(EntryId, FactId), RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let (entry, fact) =
                host.add_directory_entry(operation, directory, name, target, entropy)?;
            events.append(ProductEvent::OperationUpdated {
                operation,
                domain: Some(directory.domain),
                space: None,
                resource: Some(directory),
            });
            events.append(ProductEvent::ResourceUpdated {
                target: directory,
                version: Some(fact),
            });
            Ok((entry, fact))
        })?;
        self.inner.notify_domain_gossip(
            directory.domain,
            SyncHintKind::ResourcesUpdated(vec![(directory.resource, ResourceKind::Directory)]),
        );
        Ok(out)
    }

    pub fn rename_directory_entry(
        &self,
        operation: OperationId,
        directory: ResourceRef,
        entry: EntryId,
        name: EntryName,
    ) -> Result<FactId, RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let fact = host.rename_directory_entry(operation, directory, entry, name, entropy)?;
            events.append(ProductEvent::ResourceUpdated {
                target: directory,
                version: Some(fact),
            });
            Ok(fact)
        })?;
        self.inner.notify_domain_gossip(
            directory.domain,
            SyncHintKind::ResourcesUpdated(vec![(directory.resource, ResourceKind::Directory)]),
        );
        Ok(out)
    }

    pub fn remove_directory_entry(
        &self,
        operation: OperationId,
        directory: ResourceRef,
        entry: EntryId,
    ) -> Result<FactId, RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let fact = host.remove_directory_entry(operation, directory, entry, entropy)?;
            events.append(ProductEvent::ResourceUpdated {
                target: directory,
                version: Some(fact),
            });
            Ok(fact)
        })?;
        self.inner.notify_domain_gossip(
            directory.domain,
            SyncHintKind::ResourcesUpdated(vec![(directory.resource, ResourceKind::Directory)]),
        );
        Ok(out)
    }

    pub fn move_directory_entry(
        &self,
        operation: OperationId,
        source_directory: ResourceRef,
        entry: EntryId,
        destination_directory: ResourceRef,
        new_name: Option<EntryName>,
    ) -> Result<(EntryId, FactId, FactId), RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let res = host.move_directory_entry(
                operation,
                source_directory,
                entry,
                destination_directory,
                new_name,
                entropy,
            )?;
            events.append(ProductEvent::ResourceUpdated {
                target: source_directory,
                version: Some(res.2),
            });
            events.append(ProductEvent::ResourceUpdated {
                target: destination_directory,
                version: Some(res.1),
            });
            Ok(res)
        })?;
        if source_directory.domain == destination_directory.domain {
            self.inner.notify_domain_gossip(
                source_directory.domain,
                SyncHintKind::ResourcesUpdated(vec![
                    (source_directory.resource, ResourceKind::Directory),
                    (destination_directory.resource, ResourceKind::Directory),
                ]),
            );
        } else {
            self.inner.notify_domain_gossip(
                source_directory.domain,
                SyncHintKind::ResourcesUpdated(vec![(
                    source_directory.resource,
                    ResourceKind::Directory,
                )]),
            );
            self.inner.notify_domain_gossip(
                destination_directory.domain,
                SyncHintKind::ResourcesUpdated(vec![(
                    destination_directory.resource,
                    ResourceKind::Directory,
                )]),
            );
        }
        Ok(out)
    }

    pub fn create_file(
        &self,
        import: FileImportId,
        target: ResourceRef,
        bytes: &[u8],
    ) -> Result<FileSaveReceipt, RuntimeError> {
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let receipt = host.create_file(import, target, profile, bytes, entropy)?;
            events.append(ProductEvent::OperationUpdated {
                operation: receipt.operation,
                domain: Some(target.domain),
                space: None,
                resource: Some(target),
            });
            events.append(ProductEvent::ResourceUpdated {
                target,
                version: Some(receipt.version.fact_id()),
            });
            Ok(receipt)
        })?;
        self.inner.notify_domain_gossip(
            target.domain,
            SyncHintKind::ResourcesUpdated(vec![(target.resource, ResourceKind::File)]),
        );
        Ok(out)
    }

    pub fn create_mounted_file(
        &self,
        import: FileImportId,
        mount_operation: OperationId,
        parent: ResourceRef,
        name: EntryName,
        target: ResourceRef,
        bytes: &[u8],
    ) -> Result<(FileSaveReceipt, EntryId, FactId), RuntimeError> {
        self.create_mounted_file_with_policy(
            import,
            mount_operation,
            parent,
            name,
            target,
            None,
            bytes,
        )
    }

    #[expect(clippy::too_many_arguments)]
    pub fn create_mounted_file_with_policy(
        &self,
        import: FileImportId,
        mount_operation: OperationId,
        parent: ResourceRef,
        name: EntryName,
        target: ResourceRef,
        write_policy: Option<ResourceWritePolicy>,
        bytes: &[u8],
    ) -> Result<(FileSaveReceipt, EntryId, FactId), RuntimeError> {
        let out = self.inner.with_state(|state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let (receipt, entry, mount_fact) = host.create_mounted_file_with_policy(
                import,
                mount_operation,
                parent,
                name,
                target,
                profile,
                write_policy,
                bytes,
                entropy,
            )?;
            events.append(ProductEvent::OperationUpdated {
                operation: receipt.operation,
                domain: Some(target.domain),
                space: None,
                resource: Some(target),
            });
            events.append(ProductEvent::OperationUpdated {
                operation: mount_operation,
                domain: Some(parent.domain),
                space: None,
                resource: Some(parent),
            });
            events.append(ProductEvent::ResourceUpdated {
                target,
                version: Some(receipt.version.fact_id()),
            });
            events.append(ProductEvent::ResourceUpdated {
                target: parent,
                version: Some(mount_fact),
            });
            Ok((receipt, entry, mount_fact))
        })?;
        self.inner.notify_domain_gossip(
            parent.domain,
            SyncHintKind::ResourcesUpdated(vec![
                (target.resource, ResourceKind::File),
                (parent.resource, ResourceKind::Directory),
            ]),
        );
        Ok(out)
    }

    pub fn save_file(
        &self,
        import: FileImportId,
        target: ResourceRef,
        base: FileVersionId,
        bytes: &[u8],
    ) -> Result<FileSaveReceipt, RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let receipt = host.save_file(import, target, base, bytes, entropy)?;
            events.append(ProductEvent::OperationUpdated {
                operation: receipt.operation,
                domain: Some(target.domain),
                space: None,
                resource: Some(target),
            });
            events.append(ProductEvent::ResourceUpdated {
                target,
                version: Some(receipt.version.fact_id()),
            });
            Ok(receipt)
        })?;
        self.inner.notify_domain_gossip(
            target.domain,
            SyncHintKind::ResourcesUpdated(vec![(target.resource, ResourceKind::File)]),
        );
        Ok(out)
    }

    pub fn merge_file(
        &self,
        import: FileImportId,
        target: ResourceRef,
        parents: Vec<FileVersionId>,
        bytes: &[u8],
    ) -> Result<FileSaveReceipt, RuntimeError> {
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let receipt = host.merge_file(import, target, parents, bytes, entropy)?;
            events.append(ProductEvent::OperationUpdated {
                operation: receipt.operation,
                domain: Some(target.domain),
                space: None,
                resource: Some(target),
            });
            events.append(ProductEvent::ResourceUpdated {
                target,
                version: Some(receipt.version.fact_id()),
            });
            Ok(receipt)
        })?;
        self.inner.notify_domain_gossip(
            target.domain,
            SyncHintKind::ResourcesUpdated(vec![(target.resource, ResourceKind::File)]),
        );
        Ok(out)
    }

    pub async fn save_file_committed(
        &self,
        import: FileImportId,
        target: ResourceRef,
        base: FileVersionId,
        bytes: &[u8],
    ) -> Result<FileSaveReceipt, RuntimeError> {
        #[cfg(not(target_arch = "wasm32"))]
        let out = {
            let owned_bytes = bytes.to_vec();
            self.inner
                .with_committed_state_blocking(move |state| {
                    apply_save_file_state(state, import, target, base, &owned_bytes)
                })
                .await?
        };
        #[cfg(target_arch = "wasm32")]
        let out = with_web_object_prefetch(&self.inner, |state| {
            apply_save_file_state(state, import, target, base, bytes)
        })
        .await?;
        self.inner.notify_domain_gossip(
            target.domain,
            SyncHintKind::ResourcesUpdated(vec![(target.resource, ResourceKind::File)]),
        );
        Ok(out)
    }

    /// Atomically check the current file tips against `expected_tip` (when set)
    /// and save/merge/create inside a single runtime state critical section.
    pub async fn write_file_cas_committed(
        &self,
        import: FileImportId,
        target: ResourceRef,
        expected_tip: Option<FileVersionId>,
        bytes: &[u8],
    ) -> Result<FileSaveReceipt, RuntimeError> {
        #[cfg(not(target_arch = "wasm32"))]
        let out = {
            let owned_bytes = bytes.to_vec();
            self.inner
                .with_committed_state_blocking(move |state| {
                    apply_write_file_cas_state(state, import, target, expected_tip, &owned_bytes)
                })
                .await?
        };
        #[cfg(target_arch = "wasm32")]
        let out = with_web_object_prefetch(&self.inner, |state| {
            apply_write_file_cas_state(state, import, target, expected_tip, bytes)
        })
        .await?;
        self.inner.notify_domain_gossip(
            target.domain,
            SyncHintKind::ResourcesUpdated(vec![(target.resource, ResourceKind::File)]),
        );
        Ok(out)
    }

    /// Atomically verify that `expected_parents` equals the exact current file tip
    /// set and save/merge inside a single runtime state critical section.
    pub async fn merge_file_cas_committed(
        &self,
        import: FileImportId,
        target: ResourceRef,
        expected_parents: &[FileVersionId],
        bytes: &[u8],
    ) -> Result<FileSaveReceipt, RuntimeError> {
        if expected_parents.is_empty() {
            return Err(RuntimeError::Product(ProductError::InvalidInput));
        }
        let expected_set: BTreeSet<FileVersionId> = expected_parents.iter().copied().collect();
        if expected_set.len() != expected_parents.len() {
            return Err(RuntimeError::Product(ProductError::InvalidInput));
        }
        #[cfg(not(target_arch = "wasm32"))]
        let out = {
            let owned_parents = expected_parents.to_vec();
            let owned_bytes = bytes.to_vec();
            self.inner
                .with_committed_state_blocking(move |state| {
                    apply_merge_file_cas_state(
                        state,
                        import,
                        target,
                        &owned_parents,
                        &expected_set,
                        &owned_bytes,
                    )
                })
                .await?
        };
        #[cfg(target_arch = "wasm32")]
        let out = with_web_object_prefetch(&self.inner, |state| {
            apply_merge_file_cas_state(
                state,
                import,
                target,
                expected_parents,
                &expected_set,
                bytes,
            )
        })
        .await?;
        self.inner.notify_domain_gossip(
            target.domain,
            SyncHintKind::ResourcesUpdated(vec![(target.resource, ResourceKind::File)]),
        );
        Ok(out)
    }

    pub fn list_file_tips(&self, target: ResourceRef) -> Result<Vec<FileVersionId>, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.list_file_tips(target)?))
    }

    pub async fn resource_write_policy_committed(
        &self,
        target: ResourceRef,
    ) -> Result<Option<(ResourceWritePolicy, UserId)>, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                let mut out = None;
                state
                    .host_mut()?
                    .with_session_and_objects(|session, _, caller| {
                        let proofs = session.cached_resource_seal_proofs(target)?;
                        let kernel = session.kernel()?;
                        let handle =
                            match kernel.open_read(caller, target.domain, target.resource, &proofs)
                            {
                                Ok(h) => h,
                                Err(RuleError::MissingResource(_)) => return Ok(()),
                                Err(e) => return Err(e.into()),
                            };
                        out = kernel.resource_write_policy(&handle)?;
                        Ok(())
                    })?;
                Ok(out)
            })
            .await
    }

    pub async fn list_file_tips_committed(
        &self,
        target: ResourceRef,
    ) -> Result<Vec<FileVersionId>, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                Ok(state.host_mut()?.list_file_tips(target)?)
            })
            .await
    }

    pub fn read_file(&self, target: ResourceRef) -> Result<FileReadResult, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.read_file(target)?))
    }

    pub async fn read_file_committed(
        &self,
        target: ResourceRef,
    ) -> Result<FileReadResult, RuntimeError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.inner
                .with_committed_state_blocking(move |state| {
                    Ok(state.host_mut()?.read_file(target)?)
                })
                .await
        }
        #[cfg(target_arch = "wasm32")]
        {
            let version = self
                .inner
                .with_committed_state(|state| {
                    let host = state.host_mut()?;
                    let mut out = None;
                    host.with_session_and_objects(|session, _, caller| {
                        let proofs = session.cached_resource_seal_proofs(target)?;
                        let kernel = session.kernel()?;
                        let handle =
                            kernel.open_read(caller, target.domain, target.resource, &proofs)?;
                        let current = kernel
                            .file_history(&handle)?
                            .current()
                            .ok_or(ProductError::MissingEntry)?;
                        out = Some(FileVersionId::from_fact_id(current));
                        Ok(())
                    })?;
                    out.ok_or(RuntimeError::Product(ProductError::MissingEntry))
                })
                .await?;
            self.read_file_version_committed(target, version).await
        }
    }

    pub fn read_file_version(
        &self,
        target: ResourceRef,
        version: FileVersionId,
    ) -> Result<FileReadResult, RuntimeError> {
        self.inner.with_committed_state_now(|state| {
            Ok(state.host_mut()?.read_file_version(target, version)?)
        })
    }

    pub async fn read_file_version_committed(
        &self,
        target: ResourceRef,
        version: FileVersionId,
    ) -> Result<FileReadResult, RuntimeError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.inner
                .with_committed_state_blocking(move |state| {
                    Ok(state.host_mut()?.read_file_version(target, version)?)
                })
                .await
        }
        #[cfg(target_arch = "wasm32")]
        {
            let total_length = self
                .inner
                .with_committed_state(|state| {
                    let host = state.host_mut()?;
                    let mut out = None;
                    host.with_session_and_objects(|session, _, caller| {
                        let proofs = session.cached_resource_seal_proofs(target)?;
                        let kernel = session.kernel()?;
                        let handle = kernel.open_file_read(
                            caller,
                            replica_kernel::FileReadRequest {
                                target,
                                version: version.fact_id(),
                                proofs: &proofs,
                            },
                        )?;
                        out = Some(kernel.read_file_version(&handle)?.content.length());
                        Ok(())
                    })?;
                    out.ok_or(RuntimeError::Product(ProductError::MissingEntry))
                })
                .await?;
            let bytes =
                read_file_range_streaming(&self.inner, target, version, 0..total_length).await?;
            Ok(FileReadResult {
                target,
                version,
                total_length,
                bytes,
            })
        }
    }

    pub async fn read_file_range_committed(
        &self,
        target: ResourceRef,
        version: FileVersionId,
        range: std::ops::Range<u64>,
    ) -> Result<Vec<u8>, RuntimeError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.inner
                .with_committed_state_blocking(move |state| {
                    Ok(state
                        .host_mut()?
                        .read_file_range(target, version, range.clone())?)
                })
                .await
        }
        #[cfg(target_arch = "wasm32")]
        {
            read_file_range_streaming(&self.inner, target, version, range).await
        }
    }

    pub async fn batch_file_current_meta_committed(
        &self,
        targets: Vec<ResourceRef>,
    ) -> Result<Vec<BatchFileMetaEntry>, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                Ok(state.host_mut()?.batch_file_current_meta(&targets)?)
            })
            .await
    }

    pub fn get_local_app_record(
        &self,
        purpose: protocol_types::local::LocalRecordPurpose,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, RuntimeError> {
        self.inner.with_committed_state_now(|state| {
            Ok(state.host_mut()?.get_local_app_record(purpose, key)?)
        })
    }

    pub async fn get_local_app_record_committed(
        &self,
        purpose: protocol_types::local::LocalRecordPurpose,
        key: &[u8],
    ) -> Result<Option<Vec<u8>>, RuntimeError> {
        self.inner
            .with_committed_state(|state| {
                Ok(state.host_mut()?.get_local_app_record(purpose, key)?)
            })
            .await
    }

    pub fn put_local_app_record(
        &self,
        purpose: protocol_types::local::LocalRecordPurpose,
        key: &[u8],
        value: &[u8],
    ) -> Result<(), RuntimeError> {
        self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            Ok(host.put_local_app_record(purpose, key, value, entropy)?)
        })
    }

    pub fn delete_local_app_record(
        &self,
        purpose: protocol_types::local::LocalRecordPurpose,
        key: &[u8],
    ) -> Result<(), RuntimeError> {
        self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState { host, entropy, .. } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            Ok(host.delete_local_app_record(purpose, key, entropy)?)
        })
    }

    pub fn list_file_history(
        &self,
        target: ResourceRef,
    ) -> Result<FileHistoryListing, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.list_file_history(target)?))
    }

    pub async fn list_file_history_committed(
        &self,
        target: ResourceRef,
    ) -> Result<FileHistoryListing, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                Ok(state.host_mut()?.list_file_history(target)?)
            })
            .await
    }
}

fn apply_save_file_state<R: InstallationRepository, O: ObjectRepository>(
    state: &mut RuntimeState<R, O>,
    import: FileImportId,
    target: ResourceRef,
    base: FileVersionId,
    bytes: &[u8],
) -> Result<FileSaveReceipt, RuntimeError> {
    state.invalidate_authoritative_peers();
    let RuntimeState {
        host,
        entropy,
        events,
        ..
    } = state;
    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
    let receipt = host.save_file(import, target, base, bytes, entropy)?;
    events.append(ProductEvent::OperationUpdated {
        operation: receipt.operation,
        domain: Some(target.domain),
        space: None,
        resource: Some(target),
    });
    events.append(ProductEvent::ResourceUpdated {
        target,
        version: Some(receipt.version.fact_id()),
    });
    Ok(receipt)
}

fn apply_write_file_cas_state<R: InstallationRepository, O: ObjectRepository>(
    state: &mut RuntimeState<R, O>,
    import: FileImportId,
    target: ResourceRef,
    expected_tip: Option<FileVersionId>,
    bytes: &[u8],
) -> Result<FileSaveReceipt, RuntimeError> {
    state.invalidate_authoritative_peers();
    let profile = state.protocol_profile;
    state.invalidate_authoritative_peers();
    let RuntimeState {
        host,
        entropy,
        events,
        ..
    } = state;
    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
    let tips = host.list_file_tips(target)?;
    if let Some(expected) = expected_tip
        && (tips.len() != 1 || tips[0] != expected)
    {
        return Err(RuntimeError::Intent(IntentError::FileImportConflict));
    }
    let receipt = if tips.len() > 1 {
        host.merge_file(import, target, tips, bytes, entropy)?
    } else if let Some(base) = tips.first().copied() {
        host.save_file(import, target, base, bytes, entropy)?
    } else {
        host.create_file(import, target, profile, bytes, entropy)?
    };
    events.append(ProductEvent::OperationUpdated {
        operation: receipt.operation,
        domain: Some(target.domain),
        space: None,
        resource: Some(target),
    });
    events.append(ProductEvent::ResourceUpdated {
        target,
        version: Some(receipt.version.fact_id()),
    });
    Ok(receipt)
}

fn apply_merge_file_cas_state<R: InstallationRepository, O: ObjectRepository>(
    state: &mut RuntimeState<R, O>,
    import: FileImportId,
    target: ResourceRef,
    expected_parents: &[FileVersionId],
    expected_set: &BTreeSet<FileVersionId>,
    bytes: &[u8],
) -> Result<FileSaveReceipt, RuntimeError> {
    state.invalidate_authoritative_peers();
    let RuntimeState {
        host,
        entropy,
        events,
        ..
    } = state;
    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
    let tips = host.list_file_tips(target)?;
    let tip_set: BTreeSet<FileVersionId> = tips.iter().copied().collect();
    if &tip_set != expected_set {
        return Err(RuntimeError::Intent(IntentError::FileImportConflict));
    }
    let receipt = if expected_parents.len() > 1 {
        host.merge_file(import, target, expected_parents.to_vec(), bytes, entropy)?
    } else {
        host.save_file(import, target, expected_parents[0], bytes, entropy)?
    };
    events.append(ProductEvent::OperationUpdated {
        operation: receipt.operation,
        domain: Some(target.domain),
        space: None,
        resource: Some(target),
    });
    events.append(ProductEvent::ResourceUpdated {
        target,
        version: Some(receipt.version.fact_id()),
    });
    Ok(receipt)
}
