use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use resource_core::repository::{
    ObjectRepository, Repository, RepositoryError, RepositoryTransaction, StoredRecord,
};
use resource_repository::{FileObjectRepository, SqliteRepository};
use resource_types::cipher::CipherObjectV1;
use resource_types::{LocalRecordId, LocalStoreId, ObjectId};

pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(prefix: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let path = std::env::temp_dir().join(format!(
                "noosalt-{prefix}-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            match std::fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("{error}"),
            }
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

pub struct ExitRepository {
    pub inner: SqliteRepository,
    pub commits: usize,
    pub exit: Option<(usize, bool)>,
}

impl Repository for ExitRepository {
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }
    fn read(&self, key: LocalRecordId) -> Result<Option<StoredRecord>, RepositoryError> {
        self.inner.read(key)
    }
    fn commit(&mut self, transaction: &RepositoryTransaction) -> Result<(), RepositoryError> {
        self.commits += 1;
        if let Some((sequence, after)) = self.exit
            && self.commits == sequence
        {
            if after {
                self.inner.commit(transaction).unwrap();
            }
            std::process::exit(0);
        }
        self.inner.commit(transaction)
    }
}

pub struct ExitObjects {
    pub inner: FileObjectRepository,
    pub publication_exit: Option<bool>,
    pub removal_exit: Option<bool>,
}

impl ObjectRepository for ExitObjects {
    fn store_id(&self) -> LocalStoreId {
        self.inner.store_id()
    }
    fn recover(&mut self) -> Result<(), RepositoryError> {
        self.inner.recover()
    }
    fn read(&self, id: ObjectId) -> Result<Option<CipherObjectV1>, RepositoryError> {
        self.inner.read(id)
    }
    fn publish(&mut self, object: &CipherObjectV1) -> Result<ObjectId, RepositoryError> {
        if let Some(after) = self.publication_exit {
            if after {
                self.inner.publish(object).unwrap();
            }
            std::process::exit(0);
        }
        self.inner.publish(object)
    }
    fn remove(&mut self, id: ObjectId) -> Result<(), RepositoryError> {
        if let Some(after) = self.removal_exit {
            if after {
                self.inner.remove(id).unwrap();
            }
            std::process::exit(0);
        }
        self.inner.remove(id)
    }
}

pub fn assert_no_secrets(root: &std::path::Path, secrets: &[&[u8]]) {
    let mut pending = vec![root.to_owned()];
    while let Some(path) = pending.pop() {
        for entry in std::fs::read_dir(path).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
                continue;
            }
            let bytes = std::fs::read(path).unwrap();
            for secret in secrets {
                assert!(!bytes.windows(secret.len()).any(|window| window == *secret));
            }
        }
    }
}
