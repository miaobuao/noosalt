//! Native SQLite WAL implementation of [`RawStorePort`].
//!
//! Durability & isolation guarantees:
//! - Cross-platform exclusive writer lock (`File::try_lock()` + `Drop::unlock()`, plus Unix
//!   `O_NOFOLLOW | O_CLOEXEC` at `0o600`).
//! - Atomic schema bootstrap (`BEGIN IMMEDIATE ... COMMIT`) so a crash never leaves a valid
//!   `user_version = 1` header without tables.
//! - `PRAGMA journal_mode=WAL`, `PRAGMA synchronous=FULL`, `PRAGMA fullfsync=ON`,
//!   `PRAGMA checkpoint_fullfsync=ON`, `PRAGMA trusted_schema=OFF`.
//! - `flush_durable()` fails closed on any non-`NotFound` WAL open/sync error.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use node_substrate::hal::{
    BlobChunkId, HalError, HalFuture, KeyRange, KvNamespace, KvPage, KvWriteOp, PageCursor,
    RawStorePort, STORAGE_VERSION_V1, ScanDirection, StorageGateAction,
    evaluate_numeric_storage_gate, storage_gate_error_to_hal,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

use crate::fs_blobs::FsBlobStore;

const APPLICATION_ID: u32 = 0x5350_4B4E; // "SPKN" (Space Kernel Substrate v1)
const SCHEMA_USER_VERSION: u32 = 1;

fn ns_parts(ns: KvNamespace) -> (u8, u8) {
    match ns {
        KvNamespace::Kernel(b) => (0, b),
        KvNamespace::Fabric(b) => (1, b),
        KvNamespace::TransportSecret => (2, 0),
        KvNamespace::Service(b) => (3, b),
    }
}

/// Cross-platform exclusive writer lock enforcing single-writer discipline per database directory.
struct ExclusiveDirLock {
    file: File,
}

impl ExclusiveDirLock {
    fn acquire(lock_path: &Path) -> Result<Self, HalError> {
        #[cfg(unix)]
        let file = {
            use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, open};
            let fd = open(
                lock_path,
                OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_raw_mode(0o600),
            )
            .map_err(|e| HalError::Store(format!("open writer lock: {e}")))?;
            let st = fstat(&fd).map_err(|e| HalError::Store(format!("fstat writer lock: {e}")))?;
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                return Err(HalError::Store(
                    "refusing non-regular file or symlink at writer lock path".into(),
                ));
            }
            if (st.st_mode & 0o077) != 0 {
                fchmod(&fd, Mode::from_raw_mode(0o600))
                    .map_err(|e| HalError::Store(format!("fchmod 0o600 writer lock: {e}")))?;
            }
            File::from(fd)
        };
        #[cfg(not(unix))]
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(lock_path)
            .map_err(|e| HalError::Store(format!("open writer lock: {e}")))?;

        file.try_lock().map_err(|e| {
            HalError::Busy(format!("database already locked by another writer: {e}"))
        })?;
        Ok(Self { file })
    }
}

impl Drop for ExclusiveDirLock {
    fn drop(&mut self) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "Drop cannot propagate unlock errors; OS releases flock on fd close"
        )]
        let _ = self.file.unlock();
    }
}

/// Disjoint SQLite storage backing: makes half-populated disk path / missing writer lock unrepresentable.
enum SqliteBacking {
    DurableDisk {
        wal_path: PathBuf,
        dir_path: PathBuf,
        #[cfg(unix)]
        synced_wal_identity: Option<(u64, u64)>,
        #[cfg(not(unix))]
        wal_dir_synced: bool,
        force_next_wal_sync: bool,
        _lock: ExclusiveDirLock,
    },
    InMemory,
}

struct SqliteInner {
    conn: Connection,
    backing: SqliteBacking,
}

#[cfg(unix)]
fn file_identity(meta: &std::fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

enum BlobBacking {
    Disk(Arc<FsBlobStore>),
    Memory(Arc<Mutex<BTreeMap<BlobChunkId, Bytes>>>),
}

async fn run_blocking_io<T, F>(f: F) -> Result<T, HalError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, HalError> + Send + 'static,
{
    match tokio::runtime::Handle::try_current() {
        Ok(handle) => handle
            .spawn_blocking(f)
            .await
            .map_err(|e| HalError::Store(format!("blocking storage task failed: {e}")))?,
        Err(_) => f(),
    }
}

/// Domain-agnostic Native SQLite WAL transactional KV + content-addressed filesystem Blob store.
pub struct SqliteRawStore {
    inner: Arc<Mutex<Option<SqliteInner>>>,
    blobs: BlobBacking,
}

impl SqliteRawStore {
    /// Opens or creates a durable WAL SQLite KV store + content-addressed `blobs/` store inside `dir_path`.
    pub fn open(dir_path: impl AsRef<Path>) -> Result<Self, HalError> {
        let dir = dir_path.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)
            .map_err(|e| HalError::Store(format!("create store dir: {e}")))?;
        #[cfg(any(target_os = "ios", target_os = "macos"))]
        exclude_dir_from_apple_backup(&dir);
        let lock = ExclusiveDirLock::acquire(&dir.join("substrate.lock"))?;
        let db_path = dir.join("substrate.sqlite3");
        let mut wal_os = db_path.as_os_str().to_os_string();
        wal_os.push("-wal");
        let wal_path = PathBuf::from(wal_os);
        #[cfg(unix)]
        {
            ensure_private_regular_file(&db_path, true)?;
            // Pre-verify `-wal` and `-shm` BEFORE opening SQLite so a pre-planted symlink
            // can NEVER be followed or clobbered during WAL initialization!
            for suffix in ["-wal", "-shm"] {
                let mut sidecar = db_path.as_os_str().to_os_string();
                sidecar.push(suffix);
                ensure_private_regular_file(Path::new(&sidecar), false)?;
            }
        }
        let mut conn = Connection::open_with_flags(
            &db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(map_sql_err)?;
        configure_connection(&mut conn, true)?;
        let blobs = FsBlobStore::open(&dir)?;
        #[cfg(unix)]
        {
            for suffix in ["-wal", "-shm"] {
                let mut sidecar = db_path.as_os_str().to_os_string();
                sidecar.push(suffix);
                ensure_private_regular_file(Path::new(&sidecar), false)?;
            }
        }
        sync_parent_dir(&dir)?;
        #[cfg(unix)]
        let synced_wal_identity = std::fs::metadata(&wal_path).ok().map(|m| file_identity(&m));
        #[cfg(not(unix))]
        let wal_dir_synced = wal_path.exists();
        Ok(Self {
            inner: Arc::new(Mutex::new(Some(SqliteInner {
                conn,
                backing: SqliteBacking::DurableDisk {
                    wal_path,
                    dir_path: dir,
                    #[cfg(unix)]
                    synced_wal_identity,
                    #[cfg(not(unix))]
                    wal_dir_synced,
                    force_next_wal_sync: false,
                    _lock: lock,
                },
            }))),
            blobs: BlobBacking::Disk(Arc::new(blobs)),
        })
    }

    /// Opens an in-memory SQLite store (strictly for tests; uses identical SQL schema & semantics).
    pub fn open_in_memory() -> Result<Self, HalError> {
        let mut conn = Connection::open_in_memory().map_err(map_sql_err)?;
        configure_connection(&mut conn, false)?;
        Ok(Self {
            inner: Arc::new(Mutex::new(Some(SqliteInner {
                conn,
                backing: SqliteBacking::InMemory,
            }))),
            blobs: BlobBacking::Memory(Arc::new(Mutex::new(BTreeMap::new()))),
        })
    }

    /// Synchronously closes the SQLite connection and releases the exclusive directory writer
    /// lock. Any in-flight blocking I/O finishes cleanly before the lock is released; subsequent
    /// operations return [`HalError::Closed`].
    pub fn close(&self) {
        if let Ok(mut guard) = self.inner.lock() {
            drop(guard.take());
        }
    }

    /// Asynchronously closes the SQLite connection and releases the exclusive directory writer
    /// lock on a blocking worker thread so the async executor never stalls while waiting for an
    /// in-flight transaction to complete.
    pub async fn close_async(&self) {
        let inner = Arc::clone(&self.inner);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort shutdown close; lock poison or join failure cannot propagate"
        )]
        let _ = run_blocking_io(move || {
            if let Ok(mut guard) = inner.lock() {
                drop(guard.take());
            }
            Ok(())
        })
        .await;
    }
}

impl Drop for SqliteRawStore {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
fn exclude_dir_from_apple_backup(dir: &Path) {
    // Standard Apple bplist00 representation of `"com.apple.backupd"`, matching
    // `NSURLIsExcludedFromBackupKey` so iCloud/TimeMachine backups never transfer an
    // encrypted database without its hardware-bound Keychain master key.
    const EXCLUDE_XATTR_NAME: &str = "com.apple.metadata:com_apple_backup_excludeItem";
    const EXCLUDE_XATTR_BPLIST: &[u8] =
        b"bplist00_\x10\x11com.apple.backupd\x08\x00\x00\x00\x00\x00\x00\x01\x01\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x1c";
    let _ = rustix::fs::setxattr(
        dir,
        EXCLUDE_XATTR_NAME,
        EXCLUDE_XATTR_BPLIST,
        rustix::fs::XattrFlags::empty(),
    );
}

#[cfg(unix)]
fn ensure_private_regular_file(path: &Path, create_if_missing: bool) -> Result<(), HalError> {
    use rustix::fs::{FileType, Mode, OFlags, fchmod, fstat, open};

    let flags = if create_if_missing {
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC
    } else {
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC
    };
    let fd = match open(path, flags, Mode::from_raw_mode(0o600)) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) if !create_if_missing => return Ok(()),
        Err(e) => return Err(HalError::Store(format!("open private db file: {e}"))),
    };
    let st = fstat(&fd).map_err(|e| HalError::Store(format!("fstat db file: {e}")))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
        return Err(HalError::Store(
            "refusing non-regular file or symlink at SQLite store path".into(),
        ));
    }
    if (st.st_mode & 0o077) != 0 {
        fchmod(&fd, Mode::from_raw_mode(0o600))
            .map_err(|e| HalError::Store(format!("fchmod 0o600 db file: {e}")))?;
    }
    Ok(())
}

fn apply_runtime_pragmas(conn: &mut Connection, durable_disk: bool) -> Result<(), HalError> {
    if durable_disk {
        #[cfg(not(target_pointer_width = "32"))]
        let pragmas = "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA fullfsync=ON;
             PRAGMA checkpoint_fullfsync=ON;
             PRAGMA wal_autocheckpoint=4000;
             PRAGMA journal_size_limit=33554432;
             PRAGMA temp_store=MEMORY;
             PRAGMA trusted_schema=OFF;
             PRAGMA cache_size=-8192;
             PRAGMA mmap_size=67108864;";
        #[cfg(target_pointer_width = "32")]
        let pragmas = "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA fullfsync=ON;
             PRAGMA checkpoint_fullfsync=ON;
             PRAGMA wal_autocheckpoint=4000;
             PRAGMA journal_size_limit=33554432;
             PRAGMA temp_store=MEMORY;
             PRAGMA trusted_schema=OFF;
             PRAGMA cache_size=-4096;";
        conn.execute_batch(pragmas).map_err(map_sql_err)?;
        let mode: String = conn
            .pragma_query_value(None, "journal_mode", |row| row.get(0))
            .map_err(map_sql_err)?;
        let sync_mode: u8 = conn
            .pragma_query_value(None, "synchronous", |row| row.get(0))
            .map_err(map_sql_err)?;
        if !mode.eq_ignore_ascii_case("wal") || sync_mode != 2 {
            return Err(HalError::Store(format!(
                "SQLite WAL/FULL durability check failed (mode={mode}, sync={sync_mode})"
            )));
        }
    } else {
        conn.execute_batch("PRAGMA trusted_schema=OFF;")
            .map_err(map_sql_err)?;
    }
    Ok(())
}

fn configure_connection(conn: &mut Connection, durable_disk: bool) -> Result<(), HalError> {
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(map_sql_err)?;

    // Zero-write read-only header inspection FIRST: never toggle WAL mode or write any bytes
    // before verifying `application_id` and `user_version` against the linear storage gate!
    let app_id: u32 = conn
        .pragma_query_value(None, "application_id", |row| row.get(0))
        .map_err(map_sql_err)?;
    let user_ver: u32 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(map_sql_err)?;

    if app_id == 0 && user_ver == 0 {
        let existing_objects: i64 = conn
            .query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))
            .map_err(map_sql_err)?;
        let is_empty = existing_objects == 0;
        let StorageGateAction::Bootstrap(_) =
            evaluate_numeric_storage_gate(Some(u64::from(user_ver)), is_empty, STORAGE_VERSION_V1)
                .map_err(|err| storage_gate_error_to_hal("sqlite store", err))?
        else {
            return Err(HalError::Store(
                "unexpected SQLite bootstrap gate state".into(),
            ));
        };
        conn.execute_batch("PRAGMA auto_vacuum=INCREMENTAL;")
            .map_err(map_sql_err)?;
        apply_runtime_pragmas(conn, durable_disk)?;
        // Atomic schema bootstrap inside a single IMMEDIATE transaction so a crash can never
        // leave `user_version = 1` without `kv_store`.
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        tx.execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS kv_store (
                 ns_kind INTEGER NOT NULL,
                 ns_bucket INTEGER NOT NULL,
                 key BLOB NOT NULL,
                 value BLOB NOT NULL,
                 PRIMARY KEY (ns_kind, ns_bucket, key)
             ) WITHOUT ROWID;
             PRAGMA application_id = {APPLICATION_ID};
             PRAGMA user_version = {SCHEMA_USER_VERSION};"
        ))
        .map_err(map_sql_err)?;
        tx.commit().map_err(map_sql_err)?;
    } else if app_id != APPLICATION_ID {
        return Err(HalError::Corrupt(format!(
            "unexpected SQLite header (application_id={app_id:#x}, user_version={user_ver})"
        )));
    } else {
        match evaluate_numeric_storage_gate(Some(u64::from(user_ver)), false, STORAGE_VERSION_V1)
            .map_err(|err| storage_gate_error_to_hal("sqlite store", err))?
        {
            StorageGateAction::Ready => {
                apply_runtime_pragmas(conn, durable_disk)?;
            }
            StorageGateAction::Bootstrap(_) | StorageGateAction::Upgrade { .. } => {
                return Err(HalError::Corrupt(format!(
                    "unsupported SQLite user_version={user_ver} (expected {STORAGE_VERSION_V1})"
                )));
            }
        }
    }
    Ok(())
}

fn sync_parent_dir(dir: &Path) -> Result<(), HalError> {
    #[cfg(unix)]
    {
        let f = File::open(dir).map_err(|e| HalError::Store(format!("open dir for fsync: {e}")))?;
        f.sync_all()
            .map_err(|e| HalError::Store(format!("fsync parent dir: {e}")))?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

fn map_sql_err(err: rusqlite::Error) -> HalError {
    if let Some(code) = err.sqlite_error_code() {
        use rusqlite::ErrorCode;
        match code {
            ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked => {
                return HalError::Busy(format!("sqlite busy: {err}"));
            }
            ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase => {
                return HalError::Corrupt(format!("sqlite corrupt: {err}"));
            }
            ErrorCode::DiskFull => {
                return HalError::DiskFull(format!("sqlite disk full: {err}"));
            }
            _ => {}
        }
    }
    HalError::Store(format!("sqlite: {err}"))
}

fn prefix_upper_bound(prefix: &[u8]) -> Option<Vec<u8>> {
    if prefix.is_empty() {
        return None;
    }
    let mut upper = prefix.to_vec();
    while let Some(last) = upper.pop() {
        if last < u8::MAX {
            upper.push(last.wrapping_add(1));
            return Some(upper);
        }
    }
    None
}

impl RawStorePort for SqliteRawStore {
    fn commit_batch(&self, ops: Vec<KvWriteOp>) -> HalFuture<'_, Result<(), HalError>> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            if ops.is_empty() {
                return Ok(());
            }
            run_blocking_io(move || {
                let mut lock_guard = inner
                    .lock()
                    .map_err(|_| HalError::Store("sqlite lock poisoned".into()))?;
                let Some(guard) = lock_guard.as_mut() else {
                    return Err(HalError::Closed);
                };
                let tx = guard
                    .conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_sql_err)?;
                {
                    let mut put_stmt = None;
                    let mut del_stmt = None;
                    for op in ops {
                        match op {
                            KvWriteOp::Put { ns, key, value } => {
                                let stmt = match put_stmt.as_mut() {
                                    Some(s) => s,
                                    None => {
                                        let s = tx
                                            .prepare(
                                                "INSERT INTO kv_store (ns_kind, ns_bucket, key, value)
                                                 VALUES (?1, ?2, ?3, ?4)
                                                 ON CONFLICT(ns_kind, ns_bucket, key) DO UPDATE SET value = excluded.value",
                                            )
                                            .map_err(map_sql_err)?;
                                        put_stmt.insert(s)
                                    }
                                };
                                let (k, b) = ns_parts(ns);
                                stmt.execute(params![k, b, key, value.as_ref()])
                                    .map_err(map_sql_err)?;
                            }
                            KvWriteOp::Delete { ns, key } => {
                                let stmt = match del_stmt.as_mut() {
                                    Some(s) => s,
                                    None => {
                                        let s = tx
                                            .prepare(
                                                "DELETE FROM kv_store WHERE ns_kind = ?1 AND ns_bucket = ?2 AND key = ?3",
                                            )
                                            .map_err(map_sql_err)?;
                                        del_stmt.insert(s)
                                    }
                                };
                                let (k, b) = ns_parts(ns);
                                stmt.execute(params![k, b, key]).map_err(map_sql_err)?;
                            }
                        }
                    }
                }
                if let Err(err) = tx.commit() {
                    if let SqliteBacking::DurableDisk {
                        force_next_wal_sync,
                        ..
                    } = &mut guard.backing
                    {
                        *force_next_wal_sync = true;
                    }
                    return Err(map_sql_err(err));
                }
                Ok(())
            })
            .await
        })
    }

    fn flush_durable(&self) -> HalFuture<'_, Result<(), HalError>> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            run_blocking_io(move || {
                let mut lock_guard = inner
                    .lock()
                    .map_err(|_| HalError::Store("sqlite lock poisoned".into()))?;
                let Some(guard) = lock_guard.as_mut() else {
                    return Err(HalError::Closed);
                };
                if let SqliteBacking::DurableDisk {
                    wal_path,
                    dir_path,
                    #[cfg(unix)]
                    synced_wal_identity,
                    #[cfg(not(unix))]
                    wal_dir_synced,
                    force_next_wal_sync,
                    ..
                } = &mut guard.backing
                {
                    // Every SQLite transaction already runs with verified `PRAGMA synchronous=FULL`
                    // and `PRAGMA fullfsync=ON`, so SQLite fsyncs committed WAL frames inside
                    // `tx.commit()`. Only sync the parent directory and WAL explicitly when a new
                    // `-wal` file inode appears or after a write error, avoiding redundant fsync(dir)
                    // barriers on every single commit.
                    match std::fs::metadata(&*wal_path) {
                        Ok(meta) => {
                            #[cfg(not(unix))]
                            let _ = meta;
                            #[cfg(unix)]
                            let needs_dir_and_wal_sync = {
                                let id = file_identity(&meta);
                                *force_next_wal_sync || *synced_wal_identity != Some(id)
                            };
                            #[cfg(not(unix))]
                            let needs_dir_and_wal_sync = *force_next_wal_sync || !*wal_dir_synced;

                            if needs_dir_and_wal_sync {
                                let wal_file = File::open(&*wal_path).map_err(|e| {
                                    HalError::Store(format!("open wal for fsync: {e}"))
                                })?;
                                wal_file
                                    .sync_all()
                                    .map_err(|e| HalError::Store(format!("fsync wal: {e}")))?;
                                sync_parent_dir(dir_path)?;
                                #[cfg(unix)]
                                {
                                    *synced_wal_identity = Some(file_identity(&meta));
                                }
                                #[cfg(not(unix))]
                                {
                                    *wal_dir_synced = true;
                                }
                                *force_next_wal_sync = false;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            if *force_next_wal_sync {
                                sync_parent_dir(dir_path)?;
                                *force_next_wal_sync = false;
                            }
                            #[cfg(unix)]
                            {
                                *synced_wal_identity = None;
                            }
                            #[cfg(not(unix))]
                            {
                                *wal_dir_synced = false;
                            }
                        }
                        Err(e) => {
                            return Err(HalError::Store(format!("stat wal for fsync: {e}")));
                        }
                    }
                }
                Ok(())
            })
            .await
        })
    }

    fn get(&self, ns: KvNamespace, key: &[u8]) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        let inner = Arc::clone(&self.inner);
        let key_owned = key.to_vec();
        Box::pin(async move {
            run_blocking_io(move || {
                let lock_guard = inner
                    .lock()
                    .map_err(|_| HalError::Store("sqlite lock poisoned".into()))?;
                let Some(guard) = lock_guard.as_ref() else {
                    return Err(HalError::Closed);
                };
                let (k, b) = ns_parts(ns);
                let mut stmt = guard
                    .conn
                    .prepare(
                        "SELECT value FROM kv_store WHERE ns_kind = ?1 AND ns_bucket = ?2 AND key = ?3",
                    )
                    .map_err(map_sql_err)?;
                let val: Option<Vec<u8>> = stmt
                    .query_row(params![k, b, key_owned], |row| row.get(0))
                    .optional()
                    .map_err(map_sql_err)?;
                Ok(val.map(Bytes::from))
            })
            .await
        })
    }

    fn multi_get(
        &self,
        ns: KvNamespace,
        keys: &[Vec<u8>],
    ) -> HalFuture<'_, Result<Vec<Option<Bytes>>, HalError>> {
        let inner = Arc::clone(&self.inner);
        let keys_owned = keys.to_vec();
        Box::pin(async move {
            if keys_owned.is_empty() {
                return Ok(Vec::new());
            }
            run_blocking_io(move || {
                let mut lock_guard = inner
                    .lock()
                    .map_err(|_| HalError::Store("sqlite lock poisoned".into()))?;
                let Some(guard) = lock_guard.as_mut() else {
                    return Err(HalError::Closed);
                };
                let tx = guard
                    .conn
                    .transaction_with_behavior(TransactionBehavior::Deferred)
                    .map_err(map_sql_err)?;
                let (k, b) = ns_parts(ns);
                let mut out = Vec::with_capacity(keys_owned.len());
                {
                    let mut stmt = tx
                        .prepare(
                            "SELECT value FROM kv_store WHERE ns_kind = ?1 AND ns_bucket = ?2 AND key = ?3",
                        )
                        .map_err(map_sql_err)?;
                    for key in keys_owned {
                        let val: Option<Vec<u8>> = stmt
                            .query_row(params![k, b, key], |row| row.get(0))
                            .optional()
                            .map_err(map_sql_err)?;
                        out.push(val.map(Bytes::from));
                    }
                }
                tx.commit().map_err(map_sql_err)?;
                Ok(out)
            })
            .await
        })
    }

    fn scan_range_dir(
        &self,
        ns: KvNamespace,
        range: KeyRange,
        direction: ScanDirection,
        cursor: Option<PageCursor>,
        limit: NonZeroU32,
    ) -> HalFuture<'_, Result<KvPage, HalError>> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            run_blocking_io(move || {
                let lim = usize::try_from(limit.get()).unwrap_or(usize::MAX);
                let fetch_limit = i64::try_from(lim.saturating_add(1)).unwrap_or(i64::MAX);
                let lock_guard = inner
                    .lock()
                    .map_err(|_| HalError::Store("sqlite lock poisoned".into()))?;
                let Some(guard) = lock_guard.as_ref() else {
                    return Err(HalError::Closed);
                };
                let (k, b) = ns_parts(ns);
                let upper = prefix_upper_bound(&range.prefix);

                let mut entries: Vec<(Vec<u8>, Bytes)> = Vec::new();
                match direction {
                    ScanDirection::Forward => match (&cursor, &upper) {
                        (Some(cur), Some(hi)) => {
                            let mut stmt = guard
                                .conn
                                .prepare(
                                    "SELECT key, value FROM kv_store
                                     WHERE ns_kind = ?1 AND ns_bucket = ?2
                                       AND key >= ?3 AND key > ?4 AND key < ?5
                                     ORDER BY key ASC LIMIT ?6",
                                )
                                .map_err(map_sql_err)?;
                            let rows = stmt
                                .query_map(
                                    params![k, b, range.prefix, cur.0, hi, fetch_limit],
                                    |row| {
                                        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                                    },
                                )
                                .map_err(map_sql_err)?;
                            for r in rows {
                                let (rk, rv) = r.map_err(map_sql_err)?;
                                entries.push((rk, Bytes::from(rv)));
                            }
                        }
                        (Some(cur), None) => {
                            let mut stmt = guard
                                .conn
                                .prepare(
                                    "SELECT key, value FROM kv_store
                                     WHERE ns_kind = ?1 AND ns_bucket = ?2
                                       AND key >= ?3 AND key > ?4
                                     ORDER BY key ASC LIMIT ?5",
                                )
                                .map_err(map_sql_err)?;
                            let rows = stmt
                                .query_map(params![k, b, range.prefix, cur.0, fetch_limit], |row| {
                                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                                })
                                .map_err(map_sql_err)?;
                            for r in rows {
                                let (rk, rv) = r.map_err(map_sql_err)?;
                                entries.push((rk, Bytes::from(rv)));
                            }
                        }
                        (None, Some(hi)) => {
                            let mut stmt = guard
                                .conn
                                .prepare(
                                    "SELECT key, value FROM kv_store
                                     WHERE ns_kind = ?1 AND ns_bucket = ?2
                                       AND key >= ?3 AND key < ?4
                                     ORDER BY key ASC LIMIT ?5",
                                )
                                .map_err(map_sql_err)?;
                            let rows = stmt
                                .query_map(params![k, b, range.prefix, hi, fetch_limit], |row| {
                                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                                })
                                .map_err(map_sql_err)?;
                            for r in rows {
                                let (rk, rv) = r.map_err(map_sql_err)?;
                                entries.push((rk, Bytes::from(rv)));
                            }
                        }
                        (None, None) => {
                            let mut stmt = guard
                                .conn
                                .prepare(
                                    "SELECT key, value FROM kv_store
                                     WHERE ns_kind = ?1 AND ns_bucket = ?2 AND key >= ?3
                                     ORDER BY key ASC LIMIT ?4",
                                )
                                .map_err(map_sql_err)?;
                            let rows = stmt
                                .query_map(params![k, b, range.prefix, fetch_limit], |row| {
                                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                                })
                                .map_err(map_sql_err)?;
                            for r in rows {
                                let (rk, rv) = r.map_err(map_sql_err)?;
                                entries.push((rk, Bytes::from(rv)));
                            }
                        }
                    },
                    ScanDirection::Backward => match (&cursor, &upper) {
                        (Some(cur), Some(hi)) => {
                            let mut stmt = guard
                                .conn
                                .prepare(
                                    "SELECT key, value FROM kv_store
                                     WHERE ns_kind = ?1 AND ns_bucket = ?2
                                       AND key >= ?3 AND key < ?4 AND key < ?5
                                     ORDER BY key DESC LIMIT ?6",
                                )
                                .map_err(map_sql_err)?;
                            let rows = stmt
                                .query_map(
                                    params![k, b, range.prefix, cur.0, hi, fetch_limit],
                                    |row| {
                                        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                                    },
                                )
                                .map_err(map_sql_err)?;
                            for r in rows {
                                let (rk, rv) = r.map_err(map_sql_err)?;
                                entries.push((rk, Bytes::from(rv)));
                            }
                        }
                        (Some(cur), None) => {
                            let mut stmt = guard
                                .conn
                                .prepare(
                                    "SELECT key, value FROM kv_store
                                     WHERE ns_kind = ?1 AND ns_bucket = ?2
                                       AND key >= ?3 AND key < ?4
                                     ORDER BY key DESC LIMIT ?5",
                                )
                                .map_err(map_sql_err)?;
                            let rows = stmt
                                .query_map(params![k, b, range.prefix, cur.0, fetch_limit], |row| {
                                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                                })
                                .map_err(map_sql_err)?;
                            for r in rows {
                                let (rk, rv) = r.map_err(map_sql_err)?;
                                entries.push((rk, Bytes::from(rv)));
                            }
                        }
                        (None, Some(hi)) => {
                            let mut stmt = guard
                                .conn
                                .prepare(
                                    "SELECT key, value FROM kv_store
                                     WHERE ns_kind = ?1 AND ns_bucket = ?2
                                       AND key >= ?3 AND key < ?4
                                     ORDER BY key DESC LIMIT ?5",
                                )
                                .map_err(map_sql_err)?;
                            let rows = stmt
                                .query_map(params![k, b, range.prefix, hi, fetch_limit], |row| {
                                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                                })
                                .map_err(map_sql_err)?;
                            for r in rows {
                                let (rk, rv) = r.map_err(map_sql_err)?;
                                entries.push((rk, Bytes::from(rv)));
                            }
                        }
                        (None, None) => {
                            let mut stmt = guard
                                .conn
                                .prepare(
                                    "SELECT key, value FROM kv_store
                                     WHERE ns_kind = ?1 AND ns_bucket = ?2 AND key >= ?3
                                     ORDER BY key DESC LIMIT ?4",
                                )
                                .map_err(map_sql_err)?;
                            let rows = stmt
                                .query_map(params![k, b, range.prefix, fetch_limit], |row| {
                                    Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                                })
                                .map_err(map_sql_err)?;
                            for r in rows {
                                let (rk, rv) = r.map_err(map_sql_err)?;
                                entries.push((rk, Bytes::from(rv)));
                            }
                        }
                    },
                }

                let has_more = entries.len() > lim;
                if has_more {
                    entries.truncate(lim);
                }
                Ok(KvPage::new(entries, has_more))
            })
            .await
        })
    }

    fn delete_range(
        &self,
        ns: KvNamespace,
        start_inclusive: Vec<u8>,
        end_inclusive: Vec<u8>,
    ) -> HalFuture<'_, Result<u64, HalError>> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            if start_inclusive > end_inclusive {
                return Ok(0);
            }
            run_blocking_io(move || {
                let mut lock_guard = inner
                    .lock()
                    .map_err(|_| HalError::Store("sqlite lock poisoned".into()))?;
                let Some(guard) = lock_guard.as_mut() else {
                    return Err(HalError::Closed);
                };
                let tx = guard
                    .conn
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(map_sql_err)?;
                let deleted = {
                    let mut stmt = tx
                        .prepare(
                            "DELETE FROM kv_store
                             WHERE ns_kind = ?1 AND ns_bucket = ?2 AND key >= ?3 AND key <= ?4",
                        )
                        .map_err(map_sql_err)?;
                    let (k, b) = ns_parts(ns);
                    stmt.execute(params![k, b, start_inclusive, end_inclusive])
                        .map_err(map_sql_err)?
                };
                if let Err(err) = tx.commit() {
                    if let SqliteBacking::DurableDisk {
                        force_next_wal_sync,
                        ..
                    } = &mut guard.backing
                    {
                        *force_next_wal_sync = true;
                    }
                    return Err(map_sql_err(err));
                }
                if deleted > 0 {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort incremental page reclamation after range deletion"
                    )]
                    let _ = guard.conn.execute_batch("PRAGMA incremental_vacuum(64);");
                }
                Ok(deleted as u64)
            })
            .await
        })
    }

    fn put_blob_chunk(&self, id: BlobChunkId, bytes: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        self.put_blob_chunks(vec![(id, bytes)])
    }

    fn put_blob_chunks(
        &self,
        chunks: Vec<(BlobChunkId, Bytes)>,
    ) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            if chunks.is_empty() {
                return Ok(());
            }
            match &self.blobs {
                BlobBacking::Disk(fs) => {
                    let fs = Arc::clone(fs);
                    run_blocking_io(move || fs.put_chunks(&chunks)).await
                }
                BlobBacking::Memory(mem) => {
                    let mut guard = mem
                        .lock()
                        .map_err(|_| HalError::Store("memory blob lock poisoned".into()))?;
                    for (id, bytes) in chunks {
                        guard.insert(id, bytes);
                    }
                    Ok(())
                }
            }
        })
    }

    fn get_blob_chunk(&self, id: BlobChunkId) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        Box::pin(async move {
            match &self.blobs {
                BlobBacking::Disk(fs) => {
                    let fs = Arc::clone(fs);
                    run_blocking_io(move || fs.get_chunk(id)).await
                }
                BlobBacking::Memory(mem) => {
                    let guard = mem
                        .lock()
                        .map_err(|_| HalError::Store("memory blob lock poisoned".into()))?;
                    Ok(guard.get(&id).cloned())
                }
            }
        })
    }

    fn has_blob_chunks(
        &self,
        ids: &[BlobChunkId],
    ) -> HalFuture<'_, Result<BTreeSet<BlobChunkId>, HalError>> {
        let ids_owned = ids.to_vec();
        Box::pin(async move {
            if ids_owned.is_empty() {
                return Ok(BTreeSet::new());
            }
            match &self.blobs {
                BlobBacking::Disk(fs) => {
                    let fs = Arc::clone(fs);
                    run_blocking_io(move || fs.has_chunks(&ids_owned)).await
                }
                BlobBacking::Memory(mem) => {
                    let guard = mem
                        .lock()
                        .map_err(|_| HalError::Store("memory blob lock poisoned".into()))?;
                    Ok(ids_owned
                        .into_iter()
                        .filter(|id| guard.contains_key(id))
                        .collect())
                }
            }
        })
    }

    fn blob_chunk_sizes(
        &self,
        ids: &[BlobChunkId],
    ) -> HalFuture<'_, Result<BTreeMap<BlobChunkId, u64>, HalError>> {
        let ids_owned = ids.to_vec();
        Box::pin(async move {
            if ids_owned.is_empty() {
                return Ok(BTreeMap::new());
            }
            match &self.blobs {
                BlobBacking::Disk(fs) => {
                    let fs = Arc::clone(fs);
                    run_blocking_io(move || fs.chunk_sizes(&ids_owned)).await
                }
                BlobBacking::Memory(mem) => {
                    let guard = mem
                        .lock()
                        .map_err(|_| HalError::Store("memory blob lock poisoned".into()))?;
                    let mut out = BTreeMap::new();
                    for id in ids_owned {
                        if let Some(raw) = guard.get(&id) {
                            out.insert(id, raw.len() as u64);
                        }
                    }
                    Ok(out)
                }
            }
        })
    }

    fn delete_blob_chunks(&self, ids: &[BlobChunkId]) -> HalFuture<'_, Result<(), HalError>> {
        let ids_owned = ids.to_vec();
        Box::pin(async move {
            if ids_owned.is_empty() {
                return Ok(());
            }
            match &self.blobs {
                BlobBacking::Disk(fs) => {
                    let fs = Arc::clone(fs);
                    run_blocking_io(move || fs.delete_chunks(&ids_owned)).await
                }
                BlobBacking::Memory(mem) => {
                    let mut guard = mem
                        .lock()
                        .map_err(|_| HalError::Store("memory blob lock poisoned".into()))?;
                    for id in ids_owned {
                        guard.remove(&id);
                    }
                    Ok(())
                }
            }
        })
    }

    fn list_blob_chunk_ids(&self) -> HalFuture<'_, Result<Vec<BlobChunkId>, HalError>> {
        Box::pin(async move {
            match &self.blobs {
                BlobBacking::Disk(fs) => {
                    let fs = Arc::clone(fs);
                    run_blocking_io(move || fs.list_all_ids()).await
                }
                BlobBacking::Memory(mem) => {
                    let guard = mem
                        .lock()
                        .map_err(|_| HalError::Store("memory blob lock poisoned".into()))?;
                    Ok(guard.keys().copied().collect())
                }
            }
        })
    }

    fn list_blob_chunk_sizes(&self) -> HalFuture<'_, Result<Vec<(BlobChunkId, u64)>, HalError>> {
        Box::pin(async move {
            match &self.blobs {
                BlobBacking::Disk(fs) => {
                    let fs = Arc::clone(fs);
                    run_blocking_io(move || fs.list_all_sizes()).await
                }
                BlobBacking::Memory(mem) => {
                    let guard = mem
                        .lock()
                        .map_err(|_| HalError::Store("memory blob lock poisoned".into()))?;
                    Ok(guard
                        .iter()
                        .map(|(&id, bytes)| (id, bytes.len() as u64))
                        .collect())
                }
            }
        })
    }

    fn list_blob_chunks_page(
        &self,
        cursor: Option<BlobChunkId>,
        limit: NonZeroU32,
    ) -> HalFuture<'_, Result<node_substrate::hal::BlobChunkPage, HalError>> {
        Box::pin(async move {
            match &self.blobs {
                BlobBacking::Disk(fs) => {
                    let fs = Arc::clone(fs);
                    run_blocking_io(move || fs.list_page(cursor, limit)).await
                }
                BlobBacking::Memory(mem) => {
                    let guard = mem
                        .lock()
                        .map_err(|_| HalError::Store("memory blob lock poisoned".into()))?;
                    let max = usize::try_from(limit.get()).unwrap_or(usize::MAX);
                    let mut entries = Vec::with_capacity(max.min(guard.len()));
                    let mut has_more = false;
                    let iter: Box<dyn Iterator<Item = (&BlobChunkId, &Bytes)>> =
                        match cursor {
                            Some(after) => Box::new(guard.range((
                                std::ops::Bound::Excluded(after),
                                std::ops::Bound::Unbounded,
                            ))),
                            None => Box::new(guard.iter()),
                        };
                    for (&id, bytes) in iter {
                        if entries.len() < max {
                            entries.push((id, bytes.len() as u64));
                        } else {
                            has_more = true;
                            break;
                        }
                    }
                    Ok(node_substrate::hal::BlobChunkPage::new(entries, has_more))
                }
            }
        })
    }

    fn has_any_blob_chunks(&self) -> HalFuture<'_, Result<bool, HalError>> {
        Box::pin(async move {
            let page = self.list_blob_chunks_page(None, NonZeroU32::MIN).await?;
            Ok(!page.entries().is_empty())
        })
    }

    fn checkpoint_storage(&self) -> HalFuture<'_, Result<(), HalError>> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            run_blocking_io(move || {
                let lock_guard = inner
                    .lock()
                    .map_err(|_| HalError::Store("sqlite lock poisoned".into()))?;
                let Some(guard) = lock_guard.as_ref() else {
                    return Err(HalError::Closed);
                };
                if matches!(guard.backing, SqliteBacking::DurableDisk { .. }) {
                    guard
                        .conn
                        .execute_batch(
                            "PRAGMA incremental_vacuum(256); PRAGMA wal_checkpoint(TRUNCATE);",
                        )
                        .map_err(map_sql_err)?;
                }
                Ok(())
            })
            .await
        })
    }

    fn available_storage_bytes(&self) -> HalFuture<'_, Option<u64>> {
        let inner = Arc::clone(&self.inner);
        Box::pin(async move {
            #[cfg(unix)]
            {
                run_blocking_io(move || {
                    let dir = {
                        let Ok(lock_guard) = inner.lock() else {
                            return Ok(None);
                        };
                        let Some(guard) = lock_guard.as_ref() else {
                            return Ok(None);
                        };
                        match &guard.backing {
                            SqliteBacking::DurableDisk { dir_path, .. } => dir_path.clone(),
                            SqliteBacking::InMemory => return Ok(None),
                        }
                    };
                    Ok(rustix::fs::statvfs(&dir)
                        .ok()
                        .map(|stat| stat.f_bavail.saturating_mul(stat.f_frsize)))
                })
                .await
                .ok()
                .flatten()
            }
            #[cfg(not(unix))]
            {
                let _ = inner;
                None
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sqlite_scan_range_edge_prefixes_ff_and_cursor_pagination() {
        let store = SqliteRawStore::open_in_memory().expect("open mem");
        let ns = KvNamespace::Fabric(7);
        let keys = [
            vec![0x01, 0xFE],
            vec![0x01, 0xFF, 0x00],
            vec![0x01, 0xFF, 0x01],
            vec![0x01, 0xFF, 0xFF],
            vec![0x02, 0x00],
            vec![0xFF, 0x00],
            vec![0xFF, 0xFF],
        ];
        let ops: Vec<KvWriteOp> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| KvWriteOp::Put {
                ns,
                key: k.clone(),
                value: Bytes::from(vec![u8::try_from(i).expect("idx")]),
            })
            .collect();
        store.commit_batch(ops).await.expect("commit");

        // 1. Prefix `[0x01, 0xFF]` (upper bound carries to `[0x02]`) with page limit 2
        let p1 = store
            .scan_range(
                ns,
                KeyRange {
                    prefix: vec![0x01, 0xFF],
                },
                None,
                NonZeroU32::new(2).expect("nz"),
            )
            .await
            .expect("p1");
        assert_eq!(p1.entries().len(), 2);
        assert_eq!(p1.entries()[0].0, vec![0x01, 0xFF, 0x00]);
        assert_eq!(p1.entries()[1].0, vec![0x01, 0xFF, 0x01]);
        assert!(p1.next_cursor().is_some());

        let p2 = store
            .scan_range(
                ns,
                KeyRange {
                    prefix: vec![0x01, 0xFF],
                },
                p1.next_cursor().cloned(),
                NonZeroU32::new(2).expect("nz"),
            )
            .await
            .expect("p2");
        assert_eq!(p2.entries().len(), 1);
        assert_eq!(p2.entries()[0].0, vec![0x01, 0xFF, 0xFF]);
        assert!(p2.next_cursor().is_none());

        // 2. Prefix `[0xFF]` (all-0xFF has NO upper bound)
        let p_ff = store
            .scan_range(
                ns,
                KeyRange { prefix: vec![0xFF] },
                None,
                NonZeroU32::new(10).expect("nz"),
            )
            .await
            .expect("p_ff");
        assert_eq!(p_ff.entries().len(), 2);
        assert_eq!(p_ff.entries()[0].0, vec![0xFF, 0x00]);
        assert_eq!(p_ff.entries()[1].0, vec![0xFF, 0xFF]);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn sqlite_store_enforces_0600_perms_and_rejects_symlinks() {
        use std::os::unix::fs::{PermissionsExt, symlink};
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "spacekernel-sqlite-perms-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");

        // 1. Symlink at substrate.sqlite3 MUST be rejected!
        let decoy = dir.join("decoy");
        std::fs::write(&decoy, "untouched").expect("decoy");
        symlink(&decoy, dir.join("substrate.sqlite3")).expect("symlink");
        assert!(
            SqliteRawStore::open(&dir).is_err(),
            "symlink at sqlite store path must be rejected"
        );
        std::fs::remove_file(dir.join("substrate.sqlite3")).expect("rm symlink");

        // 2. Fresh store enforces 0o600 on lock and db files.
        let store = SqliteRawStore::open(&dir).expect("open");
        store
            .commit_batch(vec![KvWriteOp::Put {
                ns: KvNamespace::Kernel(0),
                key: b"k".to_vec(),
                value: Bytes::from_static(b"v"),
            }])
            .await
            .expect("commit");
        store.flush_durable().await.expect("flush");
        for name in ["substrate.lock", "substrate.sqlite3"] {
            let mode = std::fs::symlink_metadata(dir.join(name))
                .expect("meta")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o600, "{name} must have mode 0o600, got {mode:o}");
        }
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sqlite_store_rejects_newer_user_version_as_version_too_new() {
        use std::num::NonZeroU64;
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "spacekernel-sqlite-ver-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);

        // 1. Fresh bootstrap writes APPLICATION_ID + user_version = 1 and reopens cleanly.
        let store = SqliteRawStore::open(&dir).expect("fresh open");
        drop(store);
        let reopened = SqliteRawStore::open(&dir).expect("reopen v1");
        drop(reopened);

        // 2. Bumping user_version to 2 on a valid APPLICATION_ID database reports VersionTooNew.
        let db_path = dir.join("substrate.sqlite3");
        {
            let conn = Connection::open(&db_path).expect("raw sqlite open");
            conn.execute_batch("PRAGMA user_version = 2;")
                .expect("bump user_version");
        }
        let err = match SqliteRawStore::open(&dir) {
            Ok(_) => panic!("user_version=2 must fail closed"),
            Err(e) => e,
        };
        assert_eq!(
            err,
            HalError::VersionTooNew {
                found: Some(NonZeroU64::new(2).expect("nz")),
                supported: STORAGE_VERSION_V1,
            }
        );

        // 3. Corrupted user_version = 0 with valid APPLICATION_ID reports Corrupt error (not TooNew).
        {
            let conn = Connection::open(&db_path).expect("raw sqlite open");
            conn.execute_batch("PRAGMA user_version = 0;")
                .expect("zero user_version");
        }
        let err_zero = match SqliteRawStore::open(&dir) {
            Ok(_) => panic!("user_version=0 must fail closed"),
            Err(e) => e,
        };
        assert!(matches!(err_zero, HalError::Corrupt(_)));

        // 4. Foreign SQLite application_id with user_version = 1 MUST fail closed as Corrupt.
        {
            let conn = Connection::open(&db_path).expect("raw sqlite open");
            conn.execute_batch("PRAGMA application_id = 0x12345678; PRAGMA user_version = 1;")
                .expect("set foreign app_id");
        }
        let err_foreign = match SqliteRawStore::open(&dir) {
            Ok(_) => panic!("foreign application_id must fail closed"),
            Err(e) => e,
        };
        assert!(matches!(err_foreign, HalError::Corrupt(_)));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn transport_secret_namespace_is_isolated_from_kernel_and_fabric() {
        let store = SqliteRawStore::open_in_memory().expect("in-memory sqlite");
        let key = b"endpoint_secret_v1".to_vec();
        store
            .commit_batch(vec![
                KvWriteOp::Put {
                    ns: KvNamespace::TransportSecret,
                    key: key.clone(),
                    value: Bytes::from_static(b"secret-val"),
                },
                KvWriteOp::Put {
                    ns: KvNamespace::Fabric(9),
                    key: key.clone(),
                    value: Bytes::from_static(b"fabric-val"),
                },
                KvWriteOp::Put {
                    ns: KvNamespace::Kernel(0),
                    key: key.clone(),
                    value: Bytes::from_static(b"kernel-val"),
                },
            ])
            .await
            .expect("commit");
        assert_eq!(
            store
                .get(KvNamespace::TransportSecret, &key)
                .await
                .expect("get transport"),
            Some(Bytes::from_static(b"secret-val"))
        );
        assert_eq!(
            store
                .get(KvNamespace::Fabric(9), &key)
                .await
                .expect("get fabric"),
            Some(Bytes::from_static(b"fabric-val"))
        );
        assert_eq!(
            store
                .get(KvNamespace::Kernel(0), &key)
                .await
                .expect("get kernel"),
            Some(Bytes::from_static(b"kernel-val"))
        );
    }

    #[tokio::test]
    async fn checkpoint_storage_truncates_wal_file_on_disk() {
        let dir =
            std::env::temp_dir().join(format!("sqlite-wal-checkpoint-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = SqliteRawStore::open(&dir).expect("open disk sqlite");
        for i in 0..64u32 {
            store
                .commit_batch(vec![KvWriteOp::Put {
                    ns: KvNamespace::Kernel(0),
                    key: format!("k-{i:04}").into_bytes(),
                    value: Bytes::from(vec![0xAB; 4096]),
                }])
                .await
                .expect("commit");
        }
        let wal_path = dir.join("substrate.sqlite3-wal");
        let wal_before = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        assert!(wal_before > 0, "expected non-empty WAL before checkpoint");

        store
            .checkpoint_storage()
            .await
            .expect("checkpoint_storage");
        let wal_after = std::fs::metadata(&wal_path).map(|m| m.len()).unwrap_or(0);
        assert_eq!(wal_after, 0, "WAL file must be truncated to 0 bytes");

        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sqlite_scan_range_backward_pagination_and_boundaries() {
        let store = SqliteRawStore::open_in_memory().expect("mem sqlite");
        let ns = KvNamespace::Kernel(21);
        let mut ops = Vec::new();
        // Normal prefix, 0xFF edge prefix, and sibling prefixes.
        for i in 0u8..12 {
            ops.push(KvWriteOp::Put {
                ns,
                key: vec![0xAA, i],
                value: Bytes::from(vec![i]),
            });
            ops.push(KvWriteOp::Put {
                ns,
                key: vec![0xFF, i],
                value: Bytes::from(vec![100 + i]),
            });
        }
        ops.push(KvWriteOp::Put {
            ns,
            key: vec![0xAB, 0x00],
            value: Bytes::from_static(b"after"),
        });
        store.commit_batch(ops).await.expect("commit");

        for prefix in [vec![0xAA], vec![0xFF], Vec::new()] {
            let mut fwd = Vec::new();
            let mut cur = None;
            loop {
                let page = store
                    .scan_range_dir(
                        ns,
                        KeyRange {
                            prefix: prefix.clone(),
                        },
                        ScanDirection::Forward,
                        cur,
                        NonZeroU32::new(3).expect("nz"),
                    )
                    .await
                    .expect("fwd");
                let (items, next) = page.into_parts();
                fwd.extend(items);
                match next {
                    Some(c) => cur = Some(c),
                    None => break,
                }
            }

            let mut bwd = Vec::new();
            let mut cur = None;
            loop {
                let page = store
                    .scan_range_dir(
                        ns,
                        KeyRange {
                            prefix: prefix.clone(),
                        },
                        ScanDirection::Backward,
                        cur,
                        NonZeroU32::new(3).expect("nz"),
                    )
                    .await
                    .expect("bwd");
                let (items, next) = page.into_parts();
                bwd.extend(items);
                match next {
                    Some(c) => cur = Some(c),
                    None => break,
                }
            }
            bwd.reverse();
            assert_eq!(bwd, fwd, "backward pagination must exactly reverse forward");
        }

        // Cursor <= prefix MUST return empty page cleanly.
        let empty = store
            .scan_range_dir(
                ns,
                KeyRange { prefix: vec![0xAA] },
                ScanDirection::Backward,
                Some(PageCursor(vec![0xAA])),
                NonZeroU32::new(4).expect("nz"),
            )
            .await
            .expect("empty");
        assert!(empty.entries().is_empty());
        assert!(empty.next_cursor().is_none());

        // Cursor beyond prefix upper bound MUST still stay clamped within prefix.
        let clamped = store
            .scan_range_dir(
                ns,
                KeyRange { prefix: vec![0xAA] },
                ScanDirection::Backward,
                Some(PageCursor(vec![0xFF, 0xFF])),
                NonZeroU32::new(20).expect("nz"),
            )
            .await
            .expect("clamped");
        assert_eq!(clamped.entries().len(), 12);
        assert_eq!(clamped.entries()[0].0, vec![0xAA, 11]);
        assert_eq!(clamped.entries()[11].0, vec![0xAA, 0]);
        assert!(clamped.next_cursor().is_none());
    }

    #[tokio::test]
    async fn service_namespace_round_trip_scan_delete_range_isolation_and_purge() {
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(1);
        let dir = std::env::temp_dir().join(format!(
            "spacekernel-sqlite-service-ns-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&dir);

        {
            let store = SqliteRawStore::open(&dir).expect("open disk sqlite");
            let shared_key = b"shared-key".to_vec();
            store
                .commit_batch(vec![
                    KvWriteOp::Put {
                        ns: KvNamespace::Kernel(0),
                        key: shared_key.clone(),
                        value: Bytes::from_static(b"kernel-0"),
                    },
                    KvWriteOp::Put {
                        ns: KvNamespace::Fabric(42),
                        key: shared_key.clone(),
                        value: Bytes::from_static(b"fabric-42"),
                    },
                    KvWriteOp::Put {
                        ns: KvNamespace::TransportSecret,
                        key: shared_key.clone(),
                        value: Bytes::from_static(b"transport"),
                    },
                    KvWriteOp::Put {
                        ns: KvNamespace::Service(0),
                        key: shared_key.clone(),
                        value: Bytes::from_static(b"service-0"),
                    },
                    KvWriteOp::Put {
                        ns: KvNamespace::Service(42),
                        key: shared_key.clone(),
                        value: Bytes::from_static(b"service-42"),
                    },
                    KvWriteOp::Put {
                        ns: KvNamespace::Service(42),
                        key: b"item/01".to_vec(),
                        value: Bytes::from_static(b"v1"),
                    },
                    KvWriteOp::Put {
                        ns: KvNamespace::Service(42),
                        key: b"item/02".to_vec(),
                        value: Bytes::from_static(b"v2"),
                    },
                    KvWriteOp::Put {
                        ns: KvNamespace::Service(42),
                        key: b"item/03".to_vec(),
                        value: Bytes::from_static(b"v3"),
                    },
                    KvWriteOp::Put {
                        ns: KvNamespace::Service(255),
                        key: b"tail".to_vec(),
                        value: Bytes::from_static(b"service-255"),
                    },
                ])
                .await
                .expect("commit");
            store.flush_durable().await.expect("flush");

            // Forward and backward prefix scans stay scoped to Service(42).
            let fwd = store
                .scan_range(
                    KvNamespace::Service(42),
                    KeyRange {
                        prefix: b"item/".to_vec(),
                    },
                    None,
                    NonZeroU32::new(2).expect("nz"),
                )
                .await
                .expect("fwd p1");
            assert_eq!(fwd.entries().len(), 2);
            assert_eq!(fwd.entries()[0].0, b"item/01");
            assert_eq!(fwd.entries()[1].0, b"item/02");

            let fwd2 = store
                .scan_range(
                    KvNamespace::Service(42),
                    KeyRange {
                        prefix: b"item/".to_vec(),
                    },
                    fwd.next_cursor().cloned(),
                    NonZeroU32::new(2).expect("nz"),
                )
                .await
                .expect("fwd p2");
            assert_eq!(fwd2.entries().len(), 1);
            assert_eq!(fwd2.entries()[0].0, b"item/03");
            assert!(fwd2.next_cursor().is_none());

            let bwd = store
                .scan_range_dir(
                    KvNamespace::Service(42),
                    KeyRange {
                        prefix: b"item/".to_vec(),
                    },
                    ScanDirection::Backward,
                    None,
                    NonZeroU32::new(10).expect("nz"),
                )
                .await
                .expect("bwd");
            let bwd_keys: Vec<Vec<u8>> = bwd.entries().iter().map(|(k, _)| k.clone()).collect();
            assert_eq!(
                bwd_keys,
                vec![
                    b"item/03".to_vec(),
                    b"item/02".to_vec(),
                    b"item/01".to_vec()
                ]
            );

            // Range delete inside Service(42) removes only [item/01..=item/02].
            let deleted = store
                .delete_range(
                    KvNamespace::Service(42),
                    b"item/01".to_vec(),
                    b"item/02".to_vec(),
                )
                .await
                .expect("delete_range");
            assert_eq!(deleted, 2);
            store.flush_durable().await.expect("flush after delete");
        }

        // Reopen and verify durable Service rows and full isolation from Kernel/Fabric/TransportSecret.
        {
            let reopened = SqliteRawStore::open(&dir).expect("reopen disk sqlite");
            assert_eq!(
                reopened
                    .get(KvNamespace::Kernel(0), b"shared-key")
                    .await
                    .expect("kernel"),
                Some(Bytes::from_static(b"kernel-0"))
            );
            assert_eq!(
                reopened
                    .get(KvNamespace::Fabric(42), b"shared-key")
                    .await
                    .expect("fabric"),
                Some(Bytes::from_static(b"fabric-42"))
            );
            assert_eq!(
                reopened
                    .get(KvNamespace::TransportSecret, b"shared-key")
                    .await
                    .expect("transport"),
                Some(Bytes::from_static(b"transport"))
            );
            assert_eq!(
                reopened
                    .get(KvNamespace::Service(0), b"shared-key")
                    .await
                    .expect("service 0"),
                Some(Bytes::from_static(b"service-0"))
            );
            assert_eq!(
                reopened
                    .get(KvNamespace::Service(42), b"shared-key")
                    .await
                    .expect("service 42"),
                Some(Bytes::from_static(b"service-42"))
            );
            assert!(
                reopened
                    .get(KvNamespace::Service(42), b"item/01")
                    .await
                    .expect("deleted item 01")
                    .is_none()
            );
            assert_eq!(
                reopened
                    .get(KvNamespace::Service(42), b"item/03")
                    .await
                    .expect("surviving item 03"),
                Some(Bytes::from_static(b"v3"))
            );
            assert_eq!(
                reopened
                    .get(KvNamespace::Service(255), b"tail")
                    .await
                    .expect("service 255"),
                Some(Bytes::from_static(b"service-255"))
            );
        }

        // Account purge removes the SQLite database including all Service namespace rows.
        let dir_str = dir.to_string_lossy().into_owned();
        crate::destroy_namespace(&dir_str)
            .await
            .expect("destroy account storage namespace");
        assert!(
            !dir.exists(),
            "destroy_namespace must remove account directory containing Service rows"
        );

        // Re-opening at the purged path yields a completely empty Service namespace.
        let fresh = SqliteRawStore::open(&dir).expect("reopen fresh after purge");
        assert!(
            fresh
                .get(KvNamespace::Service(42), b"shared-key")
                .await
                .expect("fresh service 42")
                .is_none()
        );
        assert!(
            fresh
                .get(KvNamespace::Service(255), b"tail")
                .await
                .expect("fresh service 255")
                .is_none()
        );
        drop(fresh);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
