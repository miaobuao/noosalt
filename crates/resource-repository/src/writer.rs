use std::fs::{File, OpenOptions};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use resource_core::repository::RepositoryError;

pub(crate) struct WriterLock(File);

impl WriterLock {
    pub(crate) fn acquire(path: impl AsRef<Path>) -> Result<Self, RepositoryError> {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| RepositoryError::Unavailable)?;
        file.try_lock().map_err(|_| RepositoryError::Busy)?;
        Ok(Self(file))
    }
}

impl Drop for WriterLock {
    fn drop(&mut self) {
        // A concurrent spawn can inherit this file description until exec.
        // Closing only our fd would leave the writer spuriously locked.
        let _ = self.0.unlock();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn releasing_the_owner_unlocks_even_with_an_inherited_file_description() {
        let path = std::env::temp_dir().join(format!("noosalt-writer-{}", std::process::id()));
        let owner = WriterLock::acquire(&path).unwrap();
        let inherited = owner.0.try_clone().unwrap();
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
}
