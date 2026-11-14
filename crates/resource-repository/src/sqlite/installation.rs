use std::fs::File;
use std::path::Path;

use resource_core::repository::RepositoryError;
use resource_types::LocalStoreId;
use resource_types::codec::WireValue;
use resource_types::local::LocalInstallationV1;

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

    pub fn read(&mut self, directory: &File) -> Result<Option<LocalStoreId>, RepositoryError> {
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

    pub fn check(&mut self, directory: &File) -> Result<(), RepositoryError> {
        self.file.check(directory)
    }

    pub fn bind(&mut self, store: LocalStoreId, directory: &File) -> Result<(), RepositoryError> {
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

#[cfg(test)]
mod tests;
