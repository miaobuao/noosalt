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

use std::collections::BTreeSet;
use std::fs::File;
#[cfg(not(unix))]
use std::fs::OpenOptions;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use bytes::Bytes;
use node_substrate::hal::{
    BlobChunkId, HalError, HalFuture, KeyRange, KvNamespace, KvPage, KvWriteOp, PageCursor,
    RawStorePort,
};
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

const APPLICATION_ID: u32 = 0x4E53_4C55; // "NSLU" (Noosalt Substrate v1)
const SCHEMA_USER_VERSION: u32 = 1;

fn ns_parts(ns: KvNamespace) -> (u8, u8) {
    match ns {
        KvNamespace::Kernel(b) => (0, b),
        KvNamespace::Fabric(b) => (1, b),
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
        db_path: PathBuf,
        dir_path: PathBuf,
        _lock: ExclusiveDirLock,
    },
    InMemory,
}

struct SqliteInner {
    conn: Connection,
    backing: SqliteBacking,
}

/// Domain-agnostic Native SQLite WAL transactional KV + flat opaque Blob chunk store.
pub struct SqliteRawStore {
    inner: Mutex<SqliteInner>,
}

impl SqliteRawStore {
    /// Opens or creates a durable WAL SQLite store inside `dir_path` (creates directory if needed).
    pub fn open(dir_path: impl AsRef<Path>) -> Result<Self, HalError> {
        let dir = dir_path.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)
            .map_err(|e| HalError::Store(format!("create store dir: {e}")))?;
        let lock = ExclusiveDirLock::acquire(&dir.join("substrate.lock"))?;
        let db_path = dir.join("substrate.sqlite3");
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
        #[cfg(unix)]
        {
            for suffix in ["-wal", "-shm"] {
                let mut sidecar = db_path.as_os_str().to_os_string();
                sidecar.push(suffix);
                ensure_private_regular_file(Path::new(&sidecar), false)?;
            }
        }
        sync_parent_dir(&dir)?;
        Ok(Self {
            inner: Mutex::new(SqliteInner {
                conn,
                backing: SqliteBacking::DurableDisk {
                    db_path,
                    dir_path: dir,
                    _lock: lock,
                },
            }),
        })
    }

    /// Opens an in-memory SQLite store (strictly for tests; uses identical SQL schema & semantics).
    pub fn open_in_memory() -> Result<Self, HalError> {
        let mut conn = Connection::open_in_memory().map_err(map_sql_err)?;
        configure_connection(&mut conn, false)?;
        Ok(Self {
            inner: Mutex::new(SqliteInner {
                conn,
                backing: SqliteBacking::InMemory,
            }),
        })
    }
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

fn configure_connection(conn: &mut Connection, durable_disk: bool) -> Result<(), HalError> {
    conn.busy_timeout(Duration::from_secs(5))
        .map_err(map_sql_err)?;
    if durable_disk {
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             PRAGMA synchronous=FULL;
             PRAGMA fullfsync=ON;
             PRAGMA checkpoint_fullfsync=ON;
             PRAGMA temp_store=MEMORY;
             PRAGMA trusted_schema=OFF;
             PRAGMA cache_size=-8192;",
        )
        .map_err(map_sql_err)?;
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

    let app_id: u32 = conn
        .pragma_query_value(None, "application_id", |row| row.get(0))
        .map_err(map_sql_err)?;
    let user_ver: u32 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(map_sql_err)?;

    if app_id == 0 && user_ver == 0 {
        // Atomic schema bootstrap inside a single IMMEDIATE transaction so a crash can never
        // leave `user_version = 1` without `kv_store` and `blob_chunks`, and foreign non-empty
        // SQLite databases (whose default application_id/user_version are 0) are rejected fail-closed.
        let tx = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_sql_err)?;
        let existing_objects: i64 = tx
            .query_row("SELECT count(*) FROM sqlite_master", [], |row| row.get(0))
            .map_err(map_sql_err)?;
        if existing_objects != 0 {
            return Err(HalError::Store(
                "refusing to bootstrap non-empty foreign SQLite database".into(),
            ));
        }
        tx.execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS kv_store (
                 ns_kind INTEGER NOT NULL,
                 ns_bucket INTEGER NOT NULL,
                 key BLOB NOT NULL,
                 value BLOB NOT NULL,
                 PRIMARY KEY (ns_kind, ns_bucket, key)
             ) WITHOUT ROWID;
             CREATE TABLE IF NOT EXISTS blob_chunks (
                 chunk_id BLOB PRIMARY KEY,
                 data BLOB NOT NULL
             ) WITHOUT ROWID;
             PRAGMA application_id = {APPLICATION_ID};
             PRAGMA user_version = {SCHEMA_USER_VERSION};"
        ))
        .map_err(map_sql_err)?;
        tx.commit().map_err(map_sql_err)?;
    } else if app_id != APPLICATION_ID || user_ver != SCHEMA_USER_VERSION {
        return Err(HalError::Store(format!(
            "unexpected SQLite header (application_id={app_id:#x}, user_version={user_ver})"
        )));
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
        Box::pin(async move {
            if ops.is_empty() {
                return Ok(());
            }
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("sqlite lock poisoned".into()))?;
            let tx = guard
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql_err)?;
            {
                let mut put_stmt = tx
                    .prepare(
                        "INSERT INTO kv_store (ns_kind, ns_bucket, key, value)
                         VALUES (?1, ?2, ?3, ?4)
                         ON CONFLICT(ns_kind, ns_bucket, key) DO UPDATE SET value = excluded.value",
                    )
                    .map_err(map_sql_err)?;
                let mut del_stmt = tx
                    .prepare(
                        "DELETE FROM kv_store WHERE ns_kind = ?1 AND ns_bucket = ?2 AND key = ?3",
                    )
                    .map_err(map_sql_err)?;
                for op in ops {
                    match op {
                        KvWriteOp::Put { ns, key, value } => {
                            let (k, b) = ns_parts(ns);
                            put_stmt
                                .execute(params![k, b, key, value.as_ref()])
                                .map_err(map_sql_err)?;
                        }
                        KvWriteOp::Delete { ns, key } => {
                            let (k, b) = ns_parts(ns);
                            del_stmt.execute(params![k, b, key]).map_err(map_sql_err)?;
                        }
                    }
                }
            }
            tx.commit().map_err(map_sql_err)?;
            Ok(())
        })
    }

    fn flush_durable(&self) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let guard = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("sqlite lock poisoned".into()))?;
            if let SqliteBacking::DurableDisk {
                db_path, dir_path, ..
            } = &guard.backing
            {
                let mut wal_os = db_path.as_os_str().to_os_string();
                wal_os.push("-wal");
                let wal_path = PathBuf::from(wal_os);
                match File::open(&wal_path) {
                    Ok(wal_file) => {
                        wal_file
                            .sync_all()
                            .map_err(|e| HalError::Store(format!("fsync wal: {e}")))?;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(HalError::Store(format!("open wal for fsync: {e}")));
                    }
                }
                sync_parent_dir(dir_path)?;
            }
            Ok(())
        })
    }

    fn get(&self, ns: KvNamespace, key: &[u8]) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        let key_owned = key.to_vec();
        Box::pin(async move {
            let guard = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("sqlite lock poisoned".into()))?;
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
    }

    fn multi_get(
        &self,
        ns: KvNamespace,
        keys: &[Vec<u8>],
    ) -> HalFuture<'_, Result<Vec<Option<Bytes>>, HalError>> {
        let keys_owned = keys.to_vec();
        Box::pin(async move {
            let guard = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("sqlite lock poisoned".into()))?;
            let (k, b) = ns_parts(ns);
            let mut stmt = guard
                .conn
                .prepare(
                    "SELECT value FROM kv_store WHERE ns_kind = ?1 AND ns_bucket = ?2 AND key = ?3",
                )
                .map_err(map_sql_err)?;
            let mut out = Vec::new();
            for key in keys_owned {
                let val: Option<Vec<u8>> = stmt
                    .query_row(params![k, b, key], |row| row.get(0))
                    .optional()
                    .map_err(map_sql_err)?;
                out.push(val.map(Bytes::from));
            }
            Ok(out)
        })
    }

    fn scan_range(
        &self,
        ns: KvNamespace,
        range: KeyRange,
        cursor: Option<PageCursor>,
        limit: NonZeroU32,
    ) -> HalFuture<'_, Result<KvPage, HalError>> {
        Box::pin(async move {
            let lim = usize::try_from(limit.get()).unwrap_or(usize::MAX);
            let fetch_limit = i64::try_from(lim.saturating_add(1)).unwrap_or(i64::MAX);
            let guard = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("sqlite lock poisoned".into()))?;
            let (k, b) = ns_parts(ns);
            let upper = prefix_upper_bound(&range.prefix);

            let mut entries: Vec<(Vec<u8>, Bytes)> = Vec::new();
            match (&cursor, &upper) {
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
                        .query_map(params![k, b, range.prefix, cur.0, hi, fetch_limit], |row| {
                            Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
                        })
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
            }

            let has_more = entries.len() > lim;
            if has_more {
                entries.truncate(lim);
            }
            Ok(KvPage::new(entries, has_more))
        })
    }

    fn put_blob_chunk(&self, id: BlobChunkId, bytes: Bytes) -> HalFuture<'_, Result<(), HalError>> {
        Box::pin(async move {
            let guard = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("sqlite lock poisoned".into()))?;
            let mut stmt = guard
                .conn
                .prepare(
                    "INSERT INTO blob_chunks (chunk_id, data) VALUES (?1, ?2)
                     ON CONFLICT(chunk_id) DO UPDATE SET data = excluded.data",
                )
                .map_err(map_sql_err)?;
            stmt.execute(params![id.as_bytes().as_slice(), bytes.as_ref()])
                .map_err(map_sql_err)?;
            Ok(())
        })
    }

    fn get_blob_chunk(&self, id: BlobChunkId) -> HalFuture<'_, Result<Option<Bytes>, HalError>> {
        Box::pin(async move {
            let guard = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("sqlite lock poisoned".into()))?;
            let mut stmt = guard
                .conn
                .prepare("SELECT data FROM blob_chunks WHERE chunk_id = ?1")
                .map_err(map_sql_err)?;
            let val: Option<Vec<u8>> = stmt
                .query_row(params![id.as_bytes().as_slice()], |row| row.get(0))
                .optional()
                .map_err(map_sql_err)?;
            Ok(val.map(Bytes::from))
        })
    }

    fn has_blob_chunks(
        &self,
        ids: &[BlobChunkId],
    ) -> HalFuture<'_, Result<BTreeSet<BlobChunkId>, HalError>> {
        let ids_owned = ids.to_vec();
        Box::pin(async move {
            let guard = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("sqlite lock poisoned".into()))?;
            let mut stmt = guard
                .conn
                .prepare("SELECT 1 FROM blob_chunks WHERE chunk_id = ?1")
                .map_err(map_sql_err)?;
            let mut present = BTreeSet::new();
            for id in ids_owned {
                let exists = stmt
                    .query_row(params![id.as_bytes().as_slice()], |row| {
                        row.get::<_, i64>(0)
                    })
                    .optional()
                    .map_err(map_sql_err)?
                    .is_some();
                if exists {
                    present.insert(id);
                }
            }
            Ok(present)
        })
    }

    fn delete_blob_chunks(&self, ids: &[BlobChunkId]) -> HalFuture<'_, Result<(), HalError>> {
        let ids_owned = ids.to_vec();
        Box::pin(async move {
            if ids_owned.is_empty() {
                return Ok(());
            }
            let mut guard = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("sqlite lock poisoned".into()))?;
            let tx = guard
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_sql_err)?;
            {
                let mut stmt = tx
                    .prepare("DELETE FROM blob_chunks WHERE chunk_id = ?1")
                    .map_err(map_sql_err)?;
                for id in ids_owned {
                    stmt.execute(params![id.as_bytes().as_slice()])
                        .map_err(map_sql_err)?;
                }
            }
            tx.commit().map_err(map_sql_err)?;
            Ok(())
        })
    }

    fn list_blob_chunk_ids(&self) -> HalFuture<'_, Result<Vec<BlobChunkId>, HalError>> {
        Box::pin(async move {
            let guard = self
                .inner
                .lock()
                .map_err(|_| HalError::Store("sqlite lock poisoned".into()))?;
            let mut stmt = guard
                .conn
                .prepare("SELECT chunk_id FROM blob_chunks ORDER BY chunk_id ASC")
                .map_err(map_sql_err)?;
            let rows = stmt
                .query_map([], |row| row.get::<_, Vec<u8>>(0))
                .map_err(map_sql_err)?;
            let mut out = Vec::new();
            for r in rows {
                let raw = r.map_err(map_sql_err)?;
                let arr: [u8; 32] = raw
                    .try_into()
                    .map_err(|_| HalError::Store("corrupt 32B chunk_id in blob_chunks".into()))?;
                out.push(BlobChunkId::from_bytes(arr));
            }
            Ok(out)
        })
    }

    fn available_storage_bytes(&self) -> HalFuture<'_, Option<u64>> {
        Box::pin(async move {
            #[cfg(unix)]
            {
                let dir = {
                    let guard = self.inner.lock().ok()?;
                    match &guard.backing {
                        SqliteBacking::DurableDisk { dir_path, .. } => dir_path.clone(),
                        SqliteBacking::InMemory => return None,
                    }
                };
                let stat = rustix::fs::statvfs(&dir).ok()?;
                Some(stat.f_bavail.saturating_mul(stat.f_frsize))
            }
            #[cfg(not(unix))]
            {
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
            "noosalt-sqlite-perms-{}-{}",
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
}
