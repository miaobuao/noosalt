use std::path::Path;

use protocol_types::LocalStoreId;
use protocol_types::codec::WireValue;
use protocol_types::local::LocalInstallationV1;
use replica_kernel::repository::RepositoryError;

use super::DirectoryHandle;
use super::immutable::ImmutableFile;

pub(super) struct InstallationMetadata {
    file: ImmutableFile,
}

impl InstallationMetadata {
    pub fn new(database: &Path) -> Self {
        Self {
            file: ImmutableFile::new(database, ".installation"),
        }
    }

    pub fn read(
        &mut self,
        directory: &DirectoryHandle,
    ) -> Result<Option<LocalStoreId>, RepositoryError> {
        let length = LocalInstallationV1 {
            store: LocalStoreId::from_bytes([0; 32]),
        }
        .to_canonical_bytes()
        .len();
        self.file
            .read(length, directory)?
            .map(|bytes| {
                LocalInstallationV1::from_canonical_bytes(&bytes)
                    .map(|value| value.store)
                    .map_err(|_| RepositoryError::Corrupt)
            })
            .transpose()
    }

    pub fn check(&mut self, directory: &DirectoryHandle) -> Result<(), RepositoryError> {
        self.file.check(directory)
    }

    pub fn bind(
        &mut self,
        store: LocalStoreId,
        directory: &DirectoryHandle,
    ) -> Result<(), RepositoryError> {
        if let Some(existing) = self.read(directory)? {
            return if existing == store {
                Ok(())
            } else {
                Err(RepositoryError::Conflict)
            };
        }
        let bytes = LocalInstallationV1 { store }.to_canonical_bytes();
        match self.file.publish(&bytes, directory) {
            Err(RepositoryError::Conflict) => {
                self.read(directory)?;
                Err(RepositoryError::Conflict)
            }
            result => result,
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
