use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use resource_core::repository::RepositoryError;
use resource_types::LocalStoreId;
use resource_types::codec::WireValue;
use resource_types::local::LocalInstallationV1;

pub(super) struct InstallationMetadata {
    path: PathBuf,
    observed: Option<LocalStoreId>,
    sequence: u64,
    #[cfg(test)]
    fault: Option<(tests::Boundary, bool)>,
}

impl InstallationMetadata {
    pub fn new(database: &Path) -> Self {
        let mut path = database.as_os_str().to_os_string();
        path.push(".installation");
        Self {
            path: path.into(),
            observed: None,
            sequence: 0,
            #[cfg(test)]
            fault: None,
        }
    }

    pub fn read(&mut self, directory: &File) -> Result<Option<LocalStoreId>, RepositoryError> {
        let Some((file, store)) = self.read_file()? else {
            if self.observed.is_some() {
                return Err(RepositoryError::Corrupt);
            }
            return Ok(None);
        };
        self.remember(store)?;
        // A prior process may have exited after linking, before its namespace
        // barrier. Merely seeing the complete header is not durable acceptance.
        file.sync_all()
            .and_then(|()| directory.sync_all())
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        Ok(Some(store))
    }

    pub fn check(&self, directory: &File) -> Result<(), RepositoryError> {
        if let Some(expected) = self.observed {
            let (file, store) = self.read_file()?.ok_or(RepositoryError::Corrupt)?;
            if store != expected {
                return Err(RepositoryError::Corrupt);
            }
            file.sync_all()
                .and_then(|()| directory.sync_all())
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
        }
        Ok(())
    }

    pub fn bind(&mut self, store: LocalStoreId, directory: &File) -> Result<(), RepositoryError> {
        if let Some(existing) = self.read(directory)? {
            return if existing == store {
                Ok(())
            } else {
                Err(RepositoryError::Conflict)
            };
        }
        let (staged, mut file) = self.stage()?;
        let bytes = LocalInstallationV1 { store }.to_canonical_bytes();
        file.write_all(&bytes)
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        #[cfg(test)]
        self.inject(tests::Boundary::Written)?;
        file.sync_all()
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        #[cfg(test)]
        self.inject(tests::Boundary::FileSynced)?;
        match std::fs::hard_link(&staged, &self.path) {
            Ok(()) => self.remember(store)?,
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                if self.read(directory)? != Some(store) {
                    return Err(RepositoryError::Conflict);
                }
            }
            Err(_) => return Err(RepositoryError::OutcomeUnknown),
        }
        #[cfg(test)]
        self.inject(tests::Boundary::Linked)?;
        directory
            .sync_all()
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        #[cfg(test)]
        self.inject(tests::Boundary::Published)?;
        std::fs::remove_file(staged).map_err(|_| RepositoryError::OutcomeUnknown)?;
        #[cfg(test)]
        self.inject(tests::Boundary::Cleaned)?;
        directory
            .sync_all()
            .map_err(|_| RepositoryError::OutcomeUnknown)
    }

    fn read_file(&self) -> Result<Option<(File, LocalStoreId)>, RepositoryError> {
        match self.path.symlink_metadata() {
            Ok(metadata) if metadata.is_file() => {}
            Ok(_) => return Err(RepositoryError::Corrupt),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(RepositoryError::Unavailable),
        }
        let mut file = File::open(&self.path).map_err(|_| RepositoryError::Unavailable)?;
        let length = LocalInstallationV1 {
            store: LocalStoreId::from_bytes([0; 32]),
        }
        .to_canonical_bytes()
        .len();
        if file
            .metadata()
            .map_err(|_| RepositoryError::Unavailable)?
            .len()
            != length as u64
        {
            return Err(RepositoryError::Corrupt);
        }
        let mut bytes = vec![0; length];
        file.read_exact(&mut bytes)
            .map_err(|_| RepositoryError::Unavailable)?;
        if file
            .read(&mut [0])
            .map_err(|_| RepositoryError::Unavailable)?
            != 0
        {
            return Err(RepositoryError::Corrupt);
        }
        let value = LocalInstallationV1::from_canonical_bytes(&bytes)
            .map_err(|_| RepositoryError::Corrupt)?;
        Ok(Some((file, value.store)))
    }

    fn remember(&mut self, store: LocalStoreId) -> Result<(), RepositoryError> {
        if let Some(expected) = self.observed
            && store != expected
        {
            return Err(RepositoryError::Corrupt);
        }
        self.observed = Some(store);
        Ok(())
    }

    fn stage(&mut self) -> Result<(PathBuf, File), RepositoryError> {
        loop {
            let sequence = self.sequence;
            self.sequence = sequence
                .checked_add(1)
                .ok_or(RepositoryError::CounterExhausted)?;
            let mut path = self.path.as_os_str().to_os_string();
            path.push(format!(".pending.{sequence:016x}"));
            let path = PathBuf::from(path);
            match OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => return Ok((path, file)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(RepositoryError::Unavailable),
            }
        }
    }
}

#[cfg(test)]
mod tests;
