use std::fs::File;
#[cfg(not(unix))]
use std::fs::OpenOptions;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use replica_kernel::repository::RepositoryError;

/// Cooperative physical-file writer ownership, not an authorization or
/// durability receipt. The caller owns/approves the containing namespace.
pub struct WriterLock {
    file: File,
    path: PathBuf,
}

impl WriterLock {
    pub fn acquire(path: impl AsRef<Path>) -> Result<Self, RepositoryError> {
        let path = path.as_ref();
        #[cfg(unix)]
        let file = File::from(
            rustix::fs::open(
                path,
                rustix::fs::OFlags::CREATE
                    | rustix::fs::OFlags::RDWR
                    | rustix::fs::OFlags::CLOEXEC
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::NOFOLLOW,
                rustix::fs::Mode::from_raw_mode(0o600),
            )
            .map_err(|_| RepositoryError::Unavailable)?,
        );
        #[cfg(not(unix))]
        let file = {
            if let Ok(meta) = std::fs::symlink_metadata(path)
                && !meta.is_file()
            {
                return Err(RepositoryError::Corrupt);
            }
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .open(path)
                .map_err(|_| RepositoryError::Unavailable)?
        };
        let metadata = file.metadata().map_err(|_| RepositoryError::Unavailable)?;
        #[cfg(unix)]
        if !metadata.is_file() || metadata.nlink() != 1 {
            return Err(RepositoryError::Corrupt);
        }
        #[cfg(not(unix))]
        if !metadata.is_file() {
            return Err(RepositoryError::Corrupt);
        }
        file.try_lock().map_err(|_| RepositoryError::Busy)?;
        let owner = Self {
            file,
            path: path.to_owned(),
        };
        owner.check()?;
        Ok(owner)
    }

    /// Do not continue under a lock whose namespace was replaced or unlinked.
    pub fn check(&self) -> Result<(), RepositoryError> {
        let current =
            std::fs::symlink_metadata(&self.path).map_err(|_| RepositoryError::Corrupt)?;
        let held = self
            .file
            .metadata()
            .map_err(|_| RepositoryError::Unavailable)?;
        #[cfg(unix)]
        if !current.is_file()
            || current.nlink() != 1
            || held.nlink() != 1
            || current.dev() != held.dev()
            || current.ino() != held.ino()
        {
            return Err(RepositoryError::Corrupt);
        }
        #[cfg(not(unix))]
        if !current.is_file() || !held.is_file() {
            return Err(RepositoryError::Corrupt);
        }
        Ok(())
    }
}

impl Drop for WriterLock {
    fn drop(&mut self) {
        // A concurrent spawn can inherit this file description until exec.
        // Closing only our fd would leave the writer spuriously locked.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "Drop cannot propagate errors while releasing the advisory writer lock"
        )]
        let _ = self.file.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn releasing_the_owner_unlocks_even_with_an_inherited_file_description() {
        let path = std::env::temp_dir().join(format!("noosalt-writer-{}", std::process::id()));
        let owner = WriterLock::acquire(&path).unwrap();
        let inherited = owner.file.try_clone().unwrap();
        assert!(matches!(
            WriterLock::acquire(&path),
            Err(RepositoryError::Busy)
        ));
        drop(owner);
        let next = WriterLock::acquire(&path).unwrap();
        drop(inherited);
        assert!(matches!(
            WriterLock::acquire(&path),
            Err(RepositoryError::Busy)
        ));
        drop(next);
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn linked_or_replaced_writer_files_cannot_be_adopted_as_the_original_owner() {
        let root =
            std::env::temp_dir().join(format!("noosalt-writer-namespace-{}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let path = root.join("writer");
        let owner = WriterLock::acquire(&path).unwrap();
        let alias = root.join("alias");
        std::fs::hard_link(&path, &alias).unwrap();
        assert_eq!(owner.check(), Err(RepositoryError::Corrupt));
        assert!(matches!(
            WriterLock::acquire(&alias),
            Err(RepositoryError::Corrupt)
        ));
        std::fs::remove_file(&alias).unwrap();
        owner.check().unwrap();
        std::os::unix::fs::symlink(&path, &alias).unwrap();
        assert!(matches!(
            WriterLock::acquire(&alias),
            Err(RepositoryError::Unavailable)
        ));
        std::fs::rename(&path, root.join("original")).unwrap();
        let next = WriterLock::acquire(&path).unwrap();
        assert_eq!(owner.check(), Err(RepositoryError::Corrupt));
        drop((owner, next));
        std::fs::remove_dir_all(root).unwrap();
    }
}
