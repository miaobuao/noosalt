#[cfg(all(test, target_os = "linux"))]
use std::fs::File;
use std::path::{Path, PathBuf};

use protocol_types::codec::WireValue;
use protocol_types::local::{LocalBootstrapCompletionV1, LocalBootstrapIntentV1};
use protocol_types::{LocalBootstrapPlanId, LocalStoreId};
use replica_kernel::repository::{BootstrapSnapshot, RepositoryError};

use super::DirectoryHandle;
use super::creation::check_vacant;
use super::immutable::ImmutableFile;

pub(super) struct BootstrapMetadata {
    database: PathBuf,
    intent: ImmutableFile,
    plan: ImmutableFile,
    completion: ImmutableFile,
    plan_length: Option<usize>,
    rejected: bool,
}

#[cfg(all(test, target_os = "linux"))]
mod tests;

impl BootstrapMetadata {
    pub fn new(database: &Path) -> Self {
        Self {
            database: database.into(),
            intent: ImmutableFile::new(database, ".bootstrap.intent"),
            plan: ImmutableFile::new(database, ".bootstrap.plan"),
            completion: ImmutableFile::new(database, ".bootstrap.complete"),
            plan_length: None,
            rejected: false,
        }
    }

    pub fn snapshot(
        &mut self,
        length: usize,
        directory: &DirectoryHandle,
    ) -> Result<BootstrapSnapshot, RepositoryError> {
        if self.rejected {
            return Err(RepositoryError::Corrupt);
        }
        let result = self.read_snapshot(length, directory);
        if matches!(result, Err(RepositoryError::Corrupt)) {
            self.rejected = true;
        }
        result
    }

    fn read_snapshot(
        &mut self,
        length: usize,
        directory: &DirectoryHandle,
    ) -> Result<BootstrapSnapshot, RepositoryError> {
        if self.plan_length.is_some_and(|known| known != length) {
            return Err(RepositoryError::Corrupt);
        }
        self.plan_length = Some(length);
        let intent = self.read_intent(directory)?;
        let plan = self.plan.read(length, directory)?;
        let prototype = LocalBootstrapCompletionV1 {
            store: LocalStoreId::from_bytes([0; 32]),
            plan: LocalBootstrapPlanId::from_bytes([0; 32]),
        };
        let completion = self
            .completion
            .read(prototype.to_canonical_bytes().len(), directory)?
            .map(|bytes| {
                LocalBootstrapCompletionV1::from_canonical_bytes(&bytes)
                    .map_err(|_| RepositoryError::Corrupt)
            })
            .transpose()?;
        if let Some(completion) = completion {
            if intent.is_none_or(|intent| intent.store != completion.store)
                || plan.as_deref().map(LocalBootstrapPlanId::for_plan) != Some(completion.plan)
            {
                return Err(RepositoryError::Corrupt);
            }
        } else if plan.is_some() && intent.is_none() {
            return Err(RepositoryError::Corrupt);
        }
        Ok(BootstrapSnapshot {
            intent,
            plan,
            completion,
        })
    }

    pub fn check(&mut self, directory: &DirectoryHandle) -> Result<(), RepositoryError> {
        if self.rejected {
            return Err(RepositoryError::Corrupt);
        }
        self.intent.check(directory)?;
        self.plan.check(directory)?;
        self.completion.check(directory)
    }

    pub fn begin(
        &mut self,
        store: LocalStoreId,
        directory: &DirectoryHandle,
    ) -> Result<(), RepositoryError> {
        self.check(directory)?;
        check_vacant(&self.database)?;
        if let Some(intent) = self.read_intent(directory)? {
            return if intent.store == store {
                Ok(())
            } else {
                Err(RepositoryError::Conflict)
            };
        }
        self.check_fresh_namespace()?;
        self.intent.publish(
            &LocalBootstrapIntentV1 { store }.to_canonical_bytes(),
            directory,
        )
    }

    pub fn save_plan(
        &mut self,
        store: LocalStoreId,
        bytes: &[u8],
        directory: &DirectoryHandle,
    ) -> Result<(), RepositoryError> {
        let snapshot = self.snapshot(bytes.len(), directory)?;
        if snapshot.intent != Some(LocalBootstrapIntentV1 { store }) {
            return Err(RepositoryError::Conflict);
        }
        if let Some(existing) = snapshot.plan {
            return if existing == bytes {
                Ok(())
            } else {
                Err(RepositoryError::Conflict)
            };
        }
        check_vacant(&self.database)?;
        self.plan.publish(bytes, directory)
    }

    pub fn complete(
        &mut self,
        store: LocalStoreId,
        plan: LocalBootstrapPlanId,
        directory: &DirectoryHandle,
    ) -> Result<(), RepositoryError> {
        let length = self
            .plan_length
            .ok_or(RepositoryError::InvalidTransaction)?;
        let snapshot = self.snapshot(length, directory)?;
        if snapshot.intent != Some(LocalBootstrapIntentV1 { store })
            || snapshot.plan.as_deref().map(LocalBootstrapPlanId::for_plan) != Some(plan)
        {
            return Err(RepositoryError::Conflict);
        }
        self.completion.publish(
            &LocalBootstrapCompletionV1 { store, plan }.to_canonical_bytes(),
            directory,
        )
    }

    pub fn format_store(
        &mut self,
        directory: &DirectoryHandle,
    ) -> Result<LocalStoreId, RepositoryError> {
        let length = self
            .plan_length
            .ok_or(RepositoryError::InvalidTransaction)?;
        let snapshot = self.snapshot(length, directory)?;
        if snapshot.completion.is_some() {
            return Err(RepositoryError::Corrupt);
        }
        if snapshot.plan.is_none() {
            return Err(RepositoryError::InvalidTransaction);
        }
        snapshot
            .intent
            .map(|intent| intent.store)
            .ok_or(RepositoryError::Corrupt)
    }

    pub fn read_intent(
        &mut self,
        directory: &DirectoryHandle,
    ) -> Result<Option<LocalBootstrapIntentV1>, RepositoryError> {
        let prototype = LocalBootstrapIntentV1 {
            store: LocalStoreId::from_bytes([0; 32]),
        };
        self.intent
            .read(prototype.to_canonical_bytes().len(), directory)?
            .map(|bytes| {
                LocalBootstrapIntentV1::from_canonical_bytes(&bytes)
                    .map_err(|_| RepositoryError::Corrupt)
            })
            .transpose()
    }

    fn check_fresh_namespace(&self) -> Result<(), RepositoryError> {
        let parent = self.database.parent().ok_or(RepositoryError::Unavailable)?;
        let name = self
            .database
            .file_name()
            .ok_or(RepositoryError::Unavailable)?
            .as_encoded_bytes();
        let prefix = [name, b"."].concat();
        let lock = [name, b".writer-lock"].concat();
        let unpublished_intent = [name, b".bootstrap.intent.pending."].concat();
        for entry in std::fs::read_dir(parent).map_err(|_| RepositoryError::Unavailable)? {
            let entry = entry.map_err(|_| RepositoryError::Unavailable)?;
            let filename = entry.file_name();
            let bytes = filename.as_encoded_bytes();
            // Only a never-published first intent may precede all other
            // evidence. Preserve those stages, and never adopt their contents.
            if bytes != lock
                && bytes.starts_with(&prefix)
                && !bytes.starts_with(&unpublished_intent)
            {
                return Err(RepositoryError::Conflict);
            }
        }
        Ok(())
    }
}
