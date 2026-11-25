use std::collections::{BTreeMap, BTreeSet};

use peer_workflows::product::{
    BatchFileMetaEntry, DirectoryListing, DomainSummary, FileHistoryListing, FileReadResult,
    FileSaveReceipt, SealedWholeFile, SpaceSummary, execute_leased_file_read, seal_whole_file,
};
use peer_workflows::{
    FileImportOrigin, FileImportStatus, IntentError, LogSegmentSummary, ProductError,
};
use protocol_types::{
    AccessDomainId, EntryId, EntryName, FactId, FileImportId, FileVersionId, LogEventRoot,
    OperationId, ResourceId, ResourceKind, ResourceRef, ResourceWritePolicy, SpaceId, StorageEpoch,
    UserId,
};
use replica_kernel::RuleError;
use replica_kernel::authority::Role;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use replica_kernel::retention::RetentionError;

use super::RuntimeHandle;
use super::state::{RuntimeInner, RuntimeState};
use super::types::RuntimeError;
#[cfg(target_arch = "wasm32")]
use super::web_storage::{read_file_range_streaming, with_web_object_prefetch};
use crate::cursor::ProductEvent;
use crate::entropy::OsEntropy;
use crate::gossip::SyncHintKind;

const PRESEAL_MIN_BYTES: usize = 16 * 1024;
pub const MAX_STREAMING_FILE_CHUNK_BYTES: usize = 4 * 1024 * 1024;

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
        let presealed = preseal_outside_lock(&self.inner, target.domain, bytes)?;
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
            let receipt =
                host.create_file_presealed(import, target, profile, bytes, presealed, entropy)?;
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

    #[expect(
        clippy::too_many_arguments,
        reason = "explicit protocol/kernel parameters avoid transient parameter structs"
    )]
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
        let presealed = preseal_outside_lock(&self.inner, target.domain, bytes)?;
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
            let (receipt, entry, mount_fact) = host.create_mounted_file_with_policy_presealed(
                import,
                mount_operation,
                parent,
                name,
                target,
                profile,
                write_policy,
                bytes,
                presealed,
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
        let presealed = preseal_outside_lock(&self.inner, target.domain, bytes)?;
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let receipt =
                host.save_file_presealed(import, target, base, bytes, presealed, entropy)?;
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
        let presealed = preseal_outside_lock(&self.inner, target.domain, bytes)?;
        let out = self.inner.with_state(|state| {
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let receipt =
                host.merge_file_presealed(import, target, parents, bytes, presealed, entropy)?;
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
            let inner = std::sync::Arc::clone(&self.inner);
            tokio::task::spawn_blocking(move || {
                let presealed = preseal_outside_lock(&inner, target.domain, &owned_bytes)?;
                inner.with_committed_state_now(move |state| {
                    apply_save_file_state(state, import, target, base, &owned_bytes, presealed)
                })
            })
            .await
            .map_err(|err| {
                if err.is_panic() {
                    RuntimeError::LockPoisoned
                } else {
                    RuntimeError::Shutdown
                }
            })??
        };
        #[cfg(target_arch = "wasm32")]
        let out = with_web_object_prefetch(&self.inner, |state| {
            apply_save_file_state(state, import, target, base, bytes, None)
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
            let inner = std::sync::Arc::clone(&self.inner);
            tokio::task::spawn_blocking(move || {
                let presealed = preseal_outside_lock(&inner, target.domain, &owned_bytes)?;
                inner.with_committed_state_now(move |state| {
                    apply_write_file_cas_state(
                        state,
                        import,
                        target,
                        expected_tip,
                        &owned_bytes,
                        presealed,
                    )
                })
            })
            .await
            .map_err(|err| {
                if err.is_panic() {
                    RuntimeError::LockPoisoned
                } else {
                    RuntimeError::Shutdown
                }
            })??
        };
        #[cfg(target_arch = "wasm32")]
        let out = with_web_object_prefetch(&self.inner, |state| {
            apply_write_file_cas_state(state, import, target, expected_tip, bytes, None)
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
            let inner = std::sync::Arc::clone(&self.inner);
            tokio::task::spawn_blocking(move || {
                let presealed = preseal_outside_lock(&inner, target.domain, &owned_bytes)?;
                inner.with_committed_state_now(move |state| {
                    apply_merge_file_cas_state(
                        state,
                        import,
                        target,
                        &owned_parents,
                        &expected_set,
                        &owned_bytes,
                        presealed,
                    )
                })
            })
            .await
            .map_err(|err| {
                if err.is_panic() {
                    RuntimeError::LockPoisoned
                } else {
                    RuntimeError::Shutdown
                }
            })??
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
                None,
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

    /// Ensure the body closure for `target` (at `version`, or current tip when
    /// `None`) is locally complete, fetching it on demand from any connected or
    /// reachable domain peer if missing. Returns `Ok(true)` when locally ready.
    pub async fn ensure_file_body_committed(
        &self,
        target: ResourceRef,
        version: Option<FileVersionId>,
    ) -> Result<bool, RuntimeError> {
        let resolved = match version {
            Some(v) => v.fact_id(),
            None => resolve_current_file_version(&self.inner, target).await?,
        };
        crate::sync::fetch_specific_file_body(&self.inner, target, resolved).await
    }

    pub fn read_file(&self, target: ResourceRef) -> Result<FileReadResult, RuntimeError> {
        read_file_leased_or_sync(&self.inner, target, None)
    }

    pub async fn read_file_committed(
        &self,
        target: ResourceRef,
    ) -> Result<FileReadResult, RuntimeError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let first = read_file_leased_blocking(&self.inner, target, None).await;
            match first {
                Ok(res) => Ok(res),
                Err(err) if is_missing_body_error(&err) => {
                    let version = resolve_current_file_version(&self.inner, target).await?;
                    if crate::sync::fetch_specific_file_body(&self.inner, target, version).await? {
                        read_file_leased_blocking(
                            &self.inner,
                            target,
                            Some(FileVersionId::from_fact_id(version)),
                        )
                        .await
                    } else {
                        Err(err)
                    }
                }
                Err(err) => Err(err),
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let version = FileVersionId::from_fact_id(
                resolve_current_file_version(&self.inner, target).await?,
            );
            self.read_file_version_committed(target, version).await
        }
    }

    pub fn read_file_version(
        &self,
        target: ResourceRef,
        version: FileVersionId,
    ) -> Result<FileReadResult, RuntimeError> {
        read_file_leased_or_sync(&self.inner, target, Some(version))
    }

    pub async fn read_file_version_committed(
        &self,
        target: ResourceRef,
        version: FileVersionId,
    ) -> Result<FileReadResult, RuntimeError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let first = read_file_leased_blocking(&self.inner, target, Some(version)).await;
            match first {
                Ok(res) => Ok(res),
                Err(err) if is_missing_body_error(&err) => {
                    if crate::sync::fetch_specific_file_body(&self.inner, target, version.fact_id())
                        .await?
                    {
                        read_file_leased_blocking(&self.inner, target, Some(version)).await
                    } else {
                        Err(err)
                    }
                }
                Err(err) => Err(err),
            }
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
            let bytes = match read_file_range_streaming(
                &self.inner,
                target,
                version,
                0..total_length,
            )
            .await
            {
                Ok(bytes) => bytes,
                Err(err) if is_missing_body_error(&err) => {
                    if crate::sync::fetch_specific_file_body(&self.inner, target, version.fact_id())
                        .await?
                    {
                        read_file_range_streaming(&self.inner, target, version, 0..total_length)
                            .await?
                    } else {
                        return Err(err);
                    }
                }
                Err(err) => return Err(err),
            };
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
            let first =
                read_file_range_leased_blocking(&self.inner, target, version, range.clone()).await;
            match first {
                Ok(bytes) => Ok(bytes),
                Err(err) if is_missing_body_error(&err) => {
                    if crate::sync::fetch_specific_file_body(&self.inner, target, version.fact_id())
                        .await?
                    {
                        read_file_range_leased_blocking(&self.inner, target, version, range).await
                    } else {
                        Err(err)
                    }
                }
                Err(err) => Err(err),
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            match read_file_range_streaming(&self.inner, target, version, range.clone()).await {
                Ok(bytes) => Ok(bytes),
                Err(err) if is_missing_body_error(&err) => {
                    if crate::sync::fetch_specific_file_body(&self.inner, target, version.fact_id())
                        .await?
                    {
                        read_file_range_streaming(&self.inner, target, version, range).await
                    } else {
                        Err(err)
                    }
                }
                Err(err) => Err(err),
            }
        }
    }

    pub async fn read_file_range_on_demand(
        &self,
        target: ResourceRef,
        version: FileVersionId,
        offset: u64,
        len: u64,
    ) -> Result<Vec<u8>, RuntimeError> {
        let end = offset
            .checked_add(len)
            .ok_or(RuntimeError::Product(ProductError::InvalidInput))?;
        self.read_file_range_committed(target, version, offset..end)
            .await
    }

    pub fn create_append_log(
        &self,
        target: ResourceRef,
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
            let fact = host.create_append_log(target, profile, write_policy, entropy)?;
            events.append(ProductEvent::ResourceUpdated {
                target,
                version: Some(fact),
            });
            Ok(fact)
        })?;
        self.inner.notify_domain_gossip(
            target.domain,
            SyncHintKind::ResourcesUpdated(vec![(target.resource, ResourceKind::AppendLog)]),
        );
        Ok(out)
    }

    pub fn create_mounted_append_log(
        &self,
        operation: OperationId,
        parent_directory: ResourceRef,
        name: EntryName,
        log_resource: ResourceId,
        write_policy: ResourceWritePolicy,
    ) -> Result<FactId, RuntimeError> {
        let target = ResourceRef {
            domain: parent_directory.domain,
            resource: log_resource,
        };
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
            let fact = host.create_mounted_append_log(
                operation,
                parent_directory,
                name,
                log_resource,
                profile,
                write_policy,
                entropy,
            )?;
            events.append(ProductEvent::OperationUpdated {
                operation,
                domain: Some(parent_directory.domain),
                space: None,
                resource: Some(target),
            });
            events.append(ProductEvent::ResourceUpdated {
                target,
                version: Some(fact),
            });
            events.append(ProductEvent::ResourceUpdated {
                target: parent_directory,
                version: None,
            });
            Ok(fact)
        })?;
        self.inner.notify_domain_gossip(
            parent_directory.domain,
            SyncHintKind::ResourcesUpdated(vec![
                (log_resource, ResourceKind::AppendLog),
                (parent_directory.resource, ResourceKind::Directory),
            ]),
        );
        Ok(out)
    }

    pub fn append_log_segment(
        &self,
        target: ResourceRef,
        storage_epoch: StorageEpoch,
        event_count: u32,
        event_root: LogEventRoot,
        payload: &[u8],
        extra_parents: &[FactId],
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
            let fact = host.append_log_segment(
                target,
                profile,
                storage_epoch,
                event_count,
                event_root,
                payload,
                extra_parents,
                entropy,
            )?;
            events.append(ProductEvent::ResourceUpdated {
                target,
                version: Some(fact),
            });
            Ok(fact)
        })?;
        self.inner.notify_domain_gossip(
            target.domain,
            SyncHintKind::ResourcesUpdated(vec![(target.resource, ResourceKind::AppendLog)]),
        );
        Ok(out)
    }

    pub async fn append_log_segment_committed(
        &self,
        target: ResourceRef,
        storage_epoch: StorageEpoch,
        event_count: u32,
        event_root: LogEventRoot,
        payload: Vec<u8>,
        extra_parents: Vec<FactId>,
    ) -> Result<FactId, RuntimeError> {
        #[cfg(not(target_arch = "wasm32"))]
        let fact = self
            .inner
            .with_committed_state_blocking(move |state| {
                let profile = state.protocol_profile;
                state.invalidate_authoritative_peers();
                let RuntimeState {
                    host,
                    entropy,
                    events,
                    ..
                } = state;
                let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                let fact = host.append_log_segment(
                    target,
                    profile,
                    storage_epoch,
                    event_count,
                    event_root,
                    &payload,
                    &extra_parents,
                    entropy,
                )?;
                events.append(ProductEvent::ResourceUpdated {
                    target,
                    version: Some(fact),
                });
                Ok(fact)
            })
            .await?;
        #[cfg(target_arch = "wasm32")]
        let fact = with_web_object_prefetch(&self.inner, |state| {
            let profile = state.protocol_profile;
            state.invalidate_authoritative_peers();
            let RuntimeState {
                host,
                entropy,
                events,
                ..
            } = state;
            let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
            let fact = host.append_log_segment(
                target,
                profile,
                storage_epoch,
                event_count,
                event_root,
                &payload,
                &extra_parents,
                entropy,
            )?;
            events.append(ProductEvent::ResourceUpdated {
                target,
                version: Some(fact),
            });
            Ok(fact)
        })
        .await?;
        self.inner.notify_domain_gossip(
            target.domain,
            SyncHintKind::ResourcesUpdated(vec![(target.resource, ResourceKind::AppendLog)]),
        );
        Ok(fact)
    }

    pub fn list_log_segments(
        &self,
        target: ResourceRef,
    ) -> Result<Vec<LogSegmentSummary>, RuntimeError> {
        self.inner
            .with_committed_state_now(|state| Ok(state.host_mut()?.list_log_segments(target)?))
    }

    pub async fn list_log_segments_committed(
        &self,
        target: ResourceRef,
    ) -> Result<Vec<LogSegmentSummary>, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                Ok(state.host_mut()?.list_log_segments(target)?)
            })
            .await
    }

    pub fn read_log_segment_bytes(
        &self,
        target: ResourceRef,
        fact_id: FactId,
    ) -> Result<Vec<u8>, RuntimeError> {
        self.inner.with_committed_state_now(|state| {
            Ok(state.host_mut()?.read_log_segment_bytes(target, fact_id)?)
        })
    }

    pub async fn read_log_segment_bytes_committed(
        &self,
        target: ResourceRef,
        fact_id: FactId,
    ) -> Result<Vec<u8>, RuntimeError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            let first = self
                .inner
                .with_committed_state_blocking(move |state| {
                    Ok(state.host_mut()?.read_log_segment_bytes(target, fact_id)?)
                })
                .await;
            match first {
                Ok(bytes) => Ok(bytes),
                Err(err) if is_missing_body_error(&err) => {
                    if matches!(
                        crate::sync::fetch_specific_file_body(&self.inner, target, fact_id).await,
                        Ok(true)
                    ) {
                        self.inner
                            .with_committed_state_blocking(move |state| {
                                Ok(state.host_mut()?.read_log_segment_bytes(target, fact_id)?)
                            })
                            .await
                    } else {
                        Err(err)
                    }
                }
                Err(err) => Err(err),
            }
        }
        #[cfg(target_arch = "wasm32")]
        {
            let first = with_web_object_prefetch(&self.inner, |state| {
                Ok(state.host_mut()?.read_log_segment_bytes(target, fact_id)?)
            })
            .await;
            match first {
                Ok(bytes) => Ok(bytes),
                Err(err) if is_missing_body_error(&err) => {
                    if matches!(
                        crate::sync::fetch_specific_file_body(&self.inner, target, fact_id).await,
                        Ok(true)
                    ) {
                        with_web_object_prefetch(&self.inner, |state| {
                            Ok(state.host_mut()?.read_log_segment_bytes(target, fact_id)?)
                        })
                        .await
                    } else {
                        Err(err)
                    }
                }
                Err(err) => Err(err),
            }
        }
    }

    pub async fn begin_streaming_file_import_committed(
        &self,
        import: FileImportId,
        target: ResourceRef,
        origin: FileImportOrigin,
    ) -> Result<FileImportStatus, RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                if state.aborted_streaming_imports.contains(&import) {
                    return Err(RuntimeError::Intent(IntentError::InvalidFileImport));
                }
                if state.active_streaming_imports.contains_key(&import) {
                    return Err(RuntimeError::Intent(IntentError::FileImportConflict));
                }
                state.invalidate_authoritative_peers();
                let status = {
                    let RuntimeState { host, entropy, .. } = state;
                    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
                    host.begin_file_import(import, target, origin, entropy)?
                };
                state.active_streaming_imports.insert(import, target);
                Ok(status)
            })
            .await
    }

    pub async fn feed_streaming_file_chunk_committed(
        &self,
        import: FileImportId,
        offset: u64,
        chunk: &[u8],
    ) -> Result<FileImportStatus, RuntimeError> {
        if chunk.is_empty() || chunk.len() > MAX_STREAMING_FILE_CHUNK_BYTES {
            return Err(RuntimeError::Product(ProductError::InvalidInput));
        }
        let owned = chunk.to_vec();
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.inner
                .with_committed_state_blocking(move |state| {
                    feed_streaming_chunk_in_state(state, import, offset, &owned)
                })
                .await
        }
        #[cfg(target_arch = "wasm32")]
        {
            with_web_object_prefetch(&self.inner, |state| {
                feed_streaming_chunk_in_state(state, import, offset, &owned)
            })
            .await
        }
    }

    pub async fn commit_streaming_file_import_committed(
        &self,
        import: FileImportId,
        base: Option<FileVersionId>,
    ) -> Result<FileSaveReceipt, RuntimeError> {
        #[cfg(not(target_arch = "wasm32"))]
        let receipt = self
            .inner
            .with_committed_state_blocking(move |state| {
                commit_streaming_import_in_state(state, import, base)
            })
            .await?;
        #[cfg(target_arch = "wasm32")]
        let receipt = with_web_object_prefetch(&self.inner, |state| {
            commit_streaming_import_in_state(state, import, base)
        })
        .await?;
        self.inner.notify_domain_gossip(
            receipt.target.domain,
            SyncHintKind::ResourcesUpdated(vec![(receipt.target.resource, ResourceKind::File)]),
        );
        Ok(receipt)
    }

    pub async fn abort_streaming_file_import_committed(
        &self,
        import: FileImportId,
    ) -> Result<(), RuntimeError> {
        self.inner
            .with_committed_state_blocking(move |state| {
                if state.aborted_streaming_imports.contains(&import) {
                    return Ok(());
                }
                if state.active_streaming_imports.remove(&import).is_none() {
                    return Err(RuntimeError::Intent(IntentError::UnknownFileImport));
                }
                state.aborted_streaming_imports.insert(import);
                Ok(())
            })
            .await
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
        #[cfg(target_arch = "wasm32")]
        {
            with_web_object_prefetch(&self.inner, |state| {
                Ok(state.host_mut()?.get_local_app_record(purpose, key)?)
            })
            .await
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.inner
                .with_committed_state(|state| {
                    Ok(state.host_mut()?.get_local_app_record(purpose, key)?)
                })
                .await
        }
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

fn is_missing_body_error(err: &RuntimeError) -> bool {
    matches!(
        err,
        RuntimeError::Intent(
            IntentError::MissingFileObject(_)
                | IntentError::Retention(RetentionError::MissingObject(_))
        ) | RuntimeError::Product(ProductError::Intent(
            IntentError::MissingFileObject(_)
                | IntentError::Retention(RetentionError::MissingObject(_))
        ))
    )
}

const MAX_STALE_LEASE_RETRIES: u8 = 3;

fn is_stale_lease_error(err: &RuntimeError) -> bool {
    matches!(
        err,
        RuntimeError::Intent(IntentError::Retention(RetentionError::StaleLease))
            | RuntimeError::Product(ProductError::Intent(IntentError::Retention(
                RetentionError::StaleLease
            )))
    )
}

fn is_locked_error(err: &RuntimeError) -> bool {
    matches!(
        err,
        RuntimeError::Host(peer_workflows::HostError::Locked)
            | RuntimeError::Product(ProductError::Host(peer_workflows::HostError::Locked))
    )
}

async fn resolve_current_file_version<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &RuntimeInner<R, O>,
    target: ResourceRef,
) -> Result<FactId, RuntimeError> {
    inner
        .with_committed_state(|state| {
            let host = state.host_mut()?;
            let mut out = None;
            host.with_session_and_objects(|session, _, caller| {
                let proofs = session.cached_resource_seal_proofs(target)?;
                let kernel = session.kernel()?;
                let handle = kernel.open_read(caller, target.domain, target.resource, &proofs)?;
                let current = kernel
                    .file_history(&handle)?
                    .current()
                    .ok_or(ProductError::MissingEntry)?;
                out = Some(current);
                Ok(())
            })?;
            out.ok_or(RuntimeError::Product(ProductError::MissingEntry))
        })
        .await
}

fn preseal_outside_lock<R: InstallationRepository, O: ObjectRepository>(
    inner: &RuntimeInner<R, O>,
    domain: AccessDomainId,
    bytes: &[u8],
) -> Result<Option<SealedWholeFile>, RuntimeError> {
    if bytes.len() < PRESEAL_MIN_BYTES {
        return Ok(None);
    }
    let Ok(index) =
        inner.with_state(|state| Ok(state.host_mut()?.load_domain_index_key(domain)?))
    else {
        return Ok(None);
    };
    let mut entropy = OsEntropy::open().map_err(|_| {
        RuntimeError::Product(ProductError::Crypto(
            protocol_crypto::CryptoError::EntropyUnavailable,
        ))
    })?;
    Ok(Some(seal_whole_file(domain, &index, bytes, &mut entropy)?))
}

fn run_leased_file_read<R: InstallationRepository, O: ObjectRepository, T>(
    inner: &RuntimeInner<R, O>,
    target: ResourceRef,
    version: Option<FileVersionId>,
    range: Option<std::ops::Range<u64>>,
    sync_fallback: impl Fn(&mut peer_workflows::product::Host<R, O>) -> Result<T, ProductError>,
    build_output: impl Fn(FileVersionId, u64, Vec<u8>) -> T,
) -> Result<T, RuntimeError> {
    for attempt in 0..MAX_STALE_LEASE_RETRIES {
        let leased = inner.with_committed_state_now(|state| {
            Ok(state
                .host_mut()?
                .begin_leased_file_read(target, version, range.clone())?)
        })?;
        let Some((plan, reader)) = leased else {
            return inner.with_committed_state_now(|state| Ok(sync_fallback(state.host_mut()?)?));
        };
        let resolved_version = plan.version;
        let total_length = plan.total_length;
        let bytes_res = execute_leased_file_read(&plan, reader.as_ref());
        drop(reader);
        let finish_res = inner.with_committed_state_now(|state| {
            Ok(state.host_mut()?.finish_leased_file_read(plan)?)
        });
        match finish_res {
            Err(err) if is_stale_lease_error(&err) => {
                drop(bytes_res);
                if attempt + 1 < MAX_STALE_LEASE_RETRIES {
                    continue;
                }
                return Err(RuntimeError::Host(peer_workflows::HostError::Locked));
            }
            Err(err) if is_locked_error(&err) => {
                drop(bytes_res);
                return Err(err);
            }
            finish_res => {
                let bytes = bytes_res?;
                finish_res?;
                return Ok(build_output(resolved_version, total_length, bytes));
            }
        }
    }
    Err(RuntimeError::Host(peer_workflows::HostError::Locked))
}

fn read_file_leased_or_sync<R: InstallationRepository, O: ObjectRepository>(
    inner: &RuntimeInner<R, O>,
    target: ResourceRef,
    version: Option<FileVersionId>,
) -> Result<FileReadResult, RuntimeError> {
    run_leased_file_read(
        inner,
        target,
        version,
        None,
        |host| match version {
            Some(v) => host.read_file_version(target, v),
            None => host.read_file(target),
        },
        |resolved_version, total_length, bytes| FileReadResult {
            target,
            version: resolved_version,
            total_length,
            bytes,
        },
    )
}

#[cfg(not(target_arch = "wasm32"))]
async fn read_file_leased_blocking<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &std::sync::Arc<RuntimeInner<R, O>>,
    target: ResourceRef,
    version: Option<FileVersionId>,
) -> Result<FileReadResult, RuntimeError> {
    let inner = std::sync::Arc::clone(inner);
    tokio::task::spawn_blocking(move || read_file_leased_or_sync(&inner, target, version))
        .await
        .map_err(|err| {
            if err.is_panic() {
                RuntimeError::LockPoisoned
            } else {
                RuntimeError::Shutdown
            }
        })?
}

#[cfg(not(target_arch = "wasm32"))]
async fn read_file_range_leased_blocking<
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
>(
    inner: &std::sync::Arc<RuntimeInner<R, O>>,
    target: ResourceRef,
    version: FileVersionId,
    range: std::ops::Range<u64>,
) -> Result<Vec<u8>, RuntimeError> {
    let inner = std::sync::Arc::clone(inner);
    tokio::task::spawn_blocking(move || {
        run_leased_file_read(
            &inner,
            target,
            Some(version),
            Some(range.clone()),
            |host| host.read_file_range(target, version, range.clone()),
            |_, _, bytes| bytes,
        )
    })
    .await
    .map_err(|err| {
        if err.is_panic() {
            RuntimeError::LockPoisoned
        } else {
            RuntimeError::Shutdown
        }
    })?
}

fn apply_save_file_state<R: InstallationRepository, O: ObjectRepository>(
    state: &mut RuntimeState<R, O>,
    import: FileImportId,
    target: ResourceRef,
    base: FileVersionId,
    bytes: &[u8],
    presealed: Option<SealedWholeFile>,
) -> Result<FileSaveReceipt, RuntimeError> {
    state.invalidate_authoritative_peers();
    let RuntimeState {
        host,
        entropy,
        events,
        ..
    } = state;
    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
    let receipt = host.save_file_presealed(import, target, base, bytes, presealed, entropy)?;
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
    presealed: Option<SealedWholeFile>,
) -> Result<FileSaveReceipt, RuntimeError> {
    state.invalidate_authoritative_peers();
    let profile = state.protocol_profile;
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
        host.merge_file_presealed(import, target, tips, bytes, presealed, entropy)?
    } else if let Some(base) = tips.first().copied() {
        host.save_file_presealed(import, target, base, bytes, presealed, entropy)?
    } else {
        host.create_file_presealed(import, target, profile, bytes, presealed, entropy)?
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
    presealed: Option<SealedWholeFile>,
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
        host.merge_file_presealed(
            import,
            target,
            expected_parents.to_vec(),
            bytes,
            presealed,
            entropy,
        )?
    } else {
        host.save_file_presealed(
            import,
            target,
            expected_parents[0],
            bytes,
            presealed,
            entropy,
        )?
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

fn feed_streaming_chunk_in_state<R: InstallationRepository, O: ObjectRepository>(
    state: &mut RuntimeState<R, O>,
    import: FileImportId,
    offset: u64,
    chunk: &[u8],
) -> Result<FileImportStatus, RuntimeError> {
    if state.aborted_streaming_imports.contains(&import) {
        return Err(RuntimeError::Intent(IntentError::InvalidFileImport));
    }
    if !state.active_streaming_imports.contains_key(&import) {
        return Err(RuntimeError::Intent(IntentError::UnknownFileImport));
    }
    state.invalidate_authoritative_peers();
    let RuntimeState { host, entropy, .. } = state;
    let host = host.as_mut().ok_or(RuntimeError::NoHost)?;

    let mut consumed = 0_usize;
    let mut last_status = None;
    while consumed < chunk.len() {
        let step_offset = offset
            .checked_add(consumed as u64)
            .ok_or(RuntimeError::Product(ProductError::InvalidInput))?;
        let step = host.feed_file_import_step(import, step_offset, &chunk[consumed..], entropy)?;
        consumed = consumed.saturating_add(step.accepted);
        last_status = Some(step.status);
        while let Some(next_status) = host.advance_file_import_step(import, entropy)? {
            last_status = Some(next_status);
        }
        if step.accepted == 0
            && let Some(st) = &last_status
            && !st.ready
        {
            return Err(RuntimeError::Intent(IntentError::InvalidFileImport));
        }
    }
    while let Some(next_status) = host.advance_file_import_step(import, entropy)? {
        last_status = Some(next_status);
    }
    last_status.ok_or(RuntimeError::Intent(IntentError::InvalidFileImport))
}

fn commit_streaming_import_in_state<R: InstallationRepository, O: ObjectRepository>(
    state: &mut RuntimeState<R, O>,
    import: FileImportId,
    base: Option<FileVersionId>,
) -> Result<FileSaveReceipt, RuntimeError> {
    if state.aborted_streaming_imports.contains(&import) {
        return Err(RuntimeError::Intent(IntentError::InvalidFileImport));
    }
    let Some(target) = state.active_streaming_imports.get(&import).copied() else {
        return Err(RuntimeError::Intent(IntentError::UnknownFileImport));
    };
    state.invalidate_authoritative_peers();
    let protocol_profile = state.protocol_profile;
    let receipt = {
        let RuntimeState {
            host,
            entropy,
            events,
            ..
        } = state;
        let host = host.as_mut().ok_or(RuntimeError::NoHost)?;
        let origin = host.with_session_and_objects(|session, _, caller| {
            let work = session.kernel()?.open_local_work(caller)?;
            Ok(session.file_import_status(&work, import)?.origin)
        })?;
        let profile = match origin {
            FileImportOrigin::Whole { base: None } => Some(protocol_profile),
            FileImportOrigin::Whole { base: Some(_) } | FileImportOrigin::WholeMerge { .. } => None,
            FileImportOrigin::ByteRange { .. } => {
                return Err(RuntimeError::Product(ProductError::InvalidInput));
            }
        };
        let receipt = host.commit_imported_file(import, profile, base, entropy)?;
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
        receipt
    };
    state.active_streaming_imports.remove(&import);
    Ok(receipt)
}
