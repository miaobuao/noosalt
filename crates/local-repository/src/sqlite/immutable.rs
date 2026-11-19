use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use replica_kernel::repository::RepositoryError;

use super::DirectoryHandle;

/// Immutable local metadata, not a database. Extra hard links left by an exit
/// are harmless here; SQLite database publication must not use this primitive.
pub(super) struct ImmutableFile {
    path: PathBuf,
    observed: Option<Vec<u8>>,
    sequence: u64,
    rejected: bool,
    #[cfg(all(test, target_os = "linux"))]
    pub(super) fault: Option<(Boundary, bool)>,
}

impl ImmutableFile {
    pub fn new(database: &Path, suffix: &str) -> Self {
        let mut path = database.as_os_str().to_os_string();
        path.push(suffix);
        Self {
            path: path.into(),
            observed: None,
            sequence: 0,
            rejected: false,
            #[cfg(all(test, target_os = "linux"))]
            fault: None,
        }
    }

    pub fn read(
        &mut self,
        length: usize,
        directory: &DirectoryHandle,
    ) -> Result<Option<Vec<u8>>, RepositoryError> {
        if self.rejected {
            return Err(RepositoryError::Corrupt);
        }
        let result = self.read_inner(length, directory);
        if result == Err(RepositoryError::Corrupt) {
            self.rejected = true;
        }
        result
    }

    fn read_inner(
        &mut self,
        length: usize,
        directory: &DirectoryHandle,
    ) -> Result<Option<Vec<u8>>, RepositoryError> {
        match self.path.symlink_metadata() {
            Ok(metadata) if metadata.is_file() => {}
            Ok(_) => return Err(RepositoryError::Corrupt),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return if self.observed.is_some() {
                    Err(RepositoryError::Corrupt)
                } else {
                    Ok(None)
                };
            }
            Err(_) => return Err(RepositoryError::Unavailable),
        }
        #[cfg(unix)]
        let mut file = {
            let fd = rustix::fs::openat(
                directory,
                self.path.file_name().ok_or(RepositoryError::Unavailable)?,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::CLOEXEC
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK,
                rustix::fs::Mode::empty(),
            )
            .map_err(|_| RepositoryError::Unavailable)?;
            File::from(fd)
        };
        #[cfg(not(unix))]
        let mut file = File::open(&self.path).map_err(|_| RepositoryError::Unavailable)?;
        let metadata = file.metadata().map_err(|_| RepositoryError::Unavailable)?;
        if !metadata.is_file() || metadata.len() != length as u64 {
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
        self.remember(&bytes)?;
        // Visibility after an earlier exit is not a completed durability barrier.
        file.sync_all()
            .and_then(|()| directory.sync_all())
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        Ok(Some(bytes))
    }

    pub fn check(&mut self, directory: &DirectoryHandle) -> Result<(), RepositoryError> {
        if self.rejected {
            return Err(RepositoryError::Corrupt);
        }
        if let Some(bytes) = &self.observed {
            self.read(bytes.len(), directory)?;
        }
        Ok(())
    }

    pub fn publish(
        &mut self,
        bytes: &[u8],
        directory: &DirectoryHandle,
    ) -> Result<(), RepositoryError> {
        if let Some(existing) = self.read(bytes.len(), directory)? {
            return if existing == bytes {
                Ok(())
            } else {
                Err(RepositoryError::Conflict)
            };
        }
        let (staged, mut file) = self.stage()?;
        file.write_all(bytes)
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        #[cfg(all(test, target_os = "linux"))]
        self.inject(Boundary::Written)?;
        file.sync_all()
            .map_err(|_| RepositoryError::OutcomeUnknown)?;
        #[cfg(all(test, target_os = "linux"))]
        self.inject(Boundary::FileSynced)?;
        #[cfg(target_os = "linux")]
        {
            match std::fs::hard_link(&staged, &self.path) {
                Ok(()) => self.remember(bytes)?,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    if self.read(bytes.len(), directory)?.as_deref() != Some(bytes) {
                        return Err(RepositoryError::Conflict);
                    }
                }
                Err(_) => return Err(RepositoryError::OutcomeUnknown),
            }
            #[cfg(all(test, target_os = "linux"))]
            self.inject(Boundary::Linked)?;
            directory
                .sync_all()
                .map_err(|_| RepositoryError::OutcomeUnknown)?;
            #[cfg(all(test, target_os = "linux"))]
            self.inject(Boundary::Published)?;
            std::fs::remove_file(staged).map_err(|_| RepositoryError::OutcomeUnknown)?;
            #[cfg(all(test, target_os = "linux"))]
            self.inject(Boundary::Cleaned)?;
            directory
                .sync_all()
                .map_err(|_| RepositoryError::OutcomeUnknown)
        }
        #[cfg(not(target_os = "linux"))]
        {
            #[cfg(any(target_vendor = "apple", target_os = "android", target_os = "redox"))]
            {
                let from_name = staged.file_name().ok_or(RepositoryError::Unavailable)?;
                let to_name = self.path.file_name().ok_or(RepositoryError::Unavailable)?;
                match rustix::fs::renameat_with(
                    directory,
                    from_name,
                    directory,
                    to_name,
                    rustix::fs::RenameFlags::NOREPLACE,
                ) {
                    Ok(()) => self.remember(bytes)?,
                    Err(rustix::io::Errno::EXIST) => {
                        if self.read(bytes.len(), directory)?.as_deref() != Some(bytes) {
                            return Err(RepositoryError::Conflict);
                        }
                        let _ = std::fs::remove_file(&staged);
                    }
                    Err(_) => return Err(RepositoryError::OutcomeUnknown),
                }
            }
            #[cfg(all(
                unix,
                not(any(target_vendor = "apple", target_os = "android", target_os = "redox"))
            ))]
            {
                match std::fs::hard_link(&staged, &self.path) {
                    Ok(()) => {
                        self.remember(bytes)?;
                        let _ = std::fs::remove_file(&staged);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        if self.read(bytes.len(), directory)?.as_deref() != Some(bytes) {
                            return Err(RepositoryError::Conflict);
                        }
                        let _ = std::fs::remove_file(&staged);
                    }
                    Err(_) => return Err(RepositoryError::OutcomeUnknown),
                }
            }
            #[cfg(not(unix))]
            {
                if let Some(existing) = self.read(bytes.len(), directory)? {
                    let _ = std::fs::remove_file(&staged);
                    return if existing == bytes {
                        Ok(())
                    } else {
                        Err(RepositoryError::Conflict)
                    };
                }
                std::fs::rename(&staged, &self.path)
                    .map_err(|_| RepositoryError::OutcomeUnknown)?;
                self.remember(bytes)?;
            }
            directory
                .sync_all()
                .map_err(|_| RepositoryError::OutcomeUnknown)
        }
    }

    fn remember(&mut self, bytes: &[u8]) -> Result<(), RepositoryError> {
        if self
            .observed
            .as_deref()
            .is_some_and(|expected| expected != bytes)
        {
            return Err(RepositoryError::Corrupt);
        }
        self.observed = Some(bytes.to_vec());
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
            let mut opts = OpenOptions::new();
            opts.create_new(true).read(true).write(true);
            #[cfg(unix)]
            opts.mode(0o600);
            match opts.open(&path) {
                Ok(file) => return Ok((path, file)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(_) => return Err(RepositoryError::Unavailable),
            }
        }
    }

    #[cfg(all(test, target_os = "linux"))]
    fn inject(&mut self, boundary: Boundary) -> Result<(), RepositoryError> {
        if self.fault.is_some_and(|(expected, _)| expected == boundary) {
            let (_, exit) = self.fault.take().unwrap();
            if exit {
                std::process::exit(0);
            }
            return Err(RepositoryError::OutcomeUnknown);
        }
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) enum Boundary {
    Written,
    FileSynced,
    Linked,
    Published,
    Cleaned,
}
