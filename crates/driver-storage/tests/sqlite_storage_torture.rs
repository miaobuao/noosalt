//! Torture & differential equivalence suite for native `SqliteRawStore` (`driver-storage`):
//! 1. Differential fuzzing against `InMemoryRawStore` across multi-namespace batches, prefix/cursor
//!    pagination edges (`[]`, `[0x00]`, `[0xFF]`, `[0x01, 0xFF]`), blob chunks, and periodic close/reopen.
//! 2. Exclusive writer lock enforcement (`HalError::Busy`) + pre-open symlink clobber defense for
//!    `substrate.sqlite3`, `substrate.sqlite3-wal`, `substrate.sqlite3-shm`, and `substrate.lock`.
//! 3. Fail-closed rejection of foreign SQLite DBs, wrong headers, corrupted DB headers, corrupt
//!    chunk IDs, and crash-truncated trailing WAL frames preserving previously flushed commits.
#![cfg(not(target_arch = "wasm32"))]

use std::collections::BTreeSet;
use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use driver_storage::SqliteRawStore;
use node_substrate::hal::{
    BlobChunkId, HalError, KeyRange, KvNamespace, KvWriteOp, PageCursor, RawStorePort,
};
use node_substrate::mem_hal::InMemoryRawStore;

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        usize::try_from(self.next_u64() % (bound as u64)).expect("fits usize")
    }

    fn next_bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.as_chunks_mut::<8>().0 {
            *chunk = self.next_u64().to_le_bytes();
        }
        out
    }
}

fn fresh_temp_dir(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "spacekernel-storage-torture-{tag}-{}-{n}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    dir
}

async fn scan_all(
    store: &dyn RawStorePort,
    ns: KvNamespace,
    prefix: Vec<u8>,
    page_limit: u32,
) -> Vec<(Vec<u8>, Bytes)> {
    let mut out = Vec::new();
    let mut cursor: Option<PageCursor> = None;
    let limit = NonZeroU32::new(page_limit).expect("nz");
    loop {
        let page = store
            .scan_range(
                ns,
                KeyRange {
                    prefix: prefix.clone(),
                },
                cursor,
                limit,
            )
            .await
            .expect("scan_range");
        let (entries, next) = page.into_parts();
        assert!(entries.len() <= page_limit as usize);
        out.extend(entries);
        match next {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    out
}

#[test]
fn sqlite_vs_in_memory_raw_store_differential_fuzz_with_reopens() {
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for seed in 1u64..=10 {
            handles.push(scope.spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("current_thread runtime");
                rt.block_on(async move {
            let namespaces = [
                KvNamespace::Kernel(0),
                KvNamespace::Kernel(2),
                KvNamespace::Fabric(0),
                KvNamespace::Fabric(7),
                KvNamespace::TransportSecret,
                KvNamespace::Service(0),
                KvNamespace::Service(255),
            ];
            let key_pool: Vec<Vec<u8>> = vec![
                vec![],
                vec![0x00],
                vec![0x00, 0x00],
                vec![0x00, 0xFF],
                vec![0x01, 0xFE],
                vec![0x01, 0xFF],
                vec![0x01, 0xFF, 0x00],
                vec![0x01, 0xFF, 0xFF],
                vec![0x02, 0x00],
                vec![0x7F, 0x80],
                vec![0xFE, 0xFF],
                vec![0xFF],
                vec![0xFF, 0x00],
                vec![0xFF, 0xFF],
            ];
            let prefix_pool: Vec<Vec<u8>> = vec![
                vec![],
                vec![0x00],
                vec![0x01, 0xFF],
                vec![0x02],
                vec![0xFE],
                vec![0xFF],
                vec![0xFF, 0xFF],
            ];

            let mut rng = XorShift64::new(seed * 0x517C_C1B7 + 3);
            let dir = fresh_temp_dir("diff");
            let mut sqlite = SqliteRawStore::open(&dir).expect("open sqlite");
            let mem = InMemoryRawStore::new();

            let blob_ids: Vec<BlobChunkId> = (0..10)
                .map(|_| BlobChunkId::from_bytes(rng.next_bytes32()))
                .collect();

            for step in 0..55u32 {
                match rng.next_usize(6) {
                    0 | 1 => {
                        // Multi-op atomic batch with puts, overwrites, and deletes across namespaces
                        let op_count = 1 + rng.next_usize(6);
                        let mut ops = Vec::with_capacity(op_count);
                        for _ in 0..op_count {
                            let ns = namespaces[rng.next_usize(namespaces.len())];
                            let key = key_pool[rng.next_usize(key_pool.len())].clone();
                            if rng.next_usize(3) == 0 {
                                ops.push(KvWriteOp::Delete { ns, key });
                            } else {
                                let vlen = rng.next_usize(40);
                                let mut val = vec![0u8; vlen];
                                for b in &mut val {
                                    *b = (rng.next_u64() & 0xFF) as u8;
                                }
                                ops.push(KvWriteOp::Put {
                                    ns,
                                    key,
                                    value: Bytes::from(val),
                                });
                            }
                        }
                        sqlite.commit_batch(ops.clone()).await.expect("sql commit");
                        mem.commit_batch(ops).await.expect("mem commit");
                    }
                    2 => {
                        // Put blob chunk (including empty & multi-KB payloads)
                        let cid = blob_ids[rng.next_usize(blob_ids.len())];
                        let len = if rng.next_usize(4) == 0 {
                            0
                        } else {
                            1 + rng.next_usize(4096)
                        };
                        let data = Bytes::from(vec![(rng.next_u64() & 0xFF) as u8; len]);
                        sqlite
                            .put_blob_chunk(cid, data.clone())
                            .await
                            .expect("sql put blob");
                        mem.put_blob_chunk(cid, data).await.expect("mem put blob");
                    }
                    3 => {
                        // Delete subset of blob chunks
                        let n = rng.next_usize(4);
                        let ids: Vec<BlobChunkId> = (0..n)
                            .map(|_| blob_ids[rng.next_usize(blob_ids.len())])
                            .collect();
                        sqlite.delete_blob_chunks(&ids).await.expect("sql del blob");
                        mem.delete_blob_chunks(&ids).await.expect("mem del blob");
                    }
                    4 => {
                        // Flush durable + close + reopen SQLite from disk!
                        sqlite.flush_durable().await.expect("sql flush");
                        mem.flush_durable().await.expect("mem flush");
                        drop(sqlite);
                        sqlite = SqliteRawStore::open(&dir).expect("reopen sqlite");
                    }
                    _ => {
                        // Spot check get + multi_get + has_blob_chunks
                        let ns = namespaces[rng.next_usize(namespaces.len())];
                        let k = &key_pool[rng.next_usize(key_pool.len())];
                        assert_eq!(
                            sqlite.get(ns, k).await.expect("sg"),
                            mem.get(ns, k).await.expect("mg"),
                            "get mismatch (seed={seed}, step={step})"
                        );
                        let subset: Vec<Vec<u8>> = (0..4)
                            .map(|_| key_pool[rng.next_usize(key_pool.len())].clone())
                            .collect();
                        assert_eq!(
                            sqlite.multi_get(ns, &subset).await.expect("smg"),
                            mem.multi_get(ns, &subset).await.expect("mmg"),
                            "multi_get mismatch (seed={seed}, step={step})"
                        );
                        assert_eq!(
                            sqlite.has_blob_chunks(&blob_ids).await.expect("sh"),
                            mem.has_blob_chunks(&blob_ids).await.expect("mh"),
                            "has_blob_chunks mismatch (seed={seed}, step={step})"
                        );
                    }
                }

                // Every 10 steps: exhaustive scan_range + blob inventory differential check!
                if step % 10 == 9 {
                    for &ns in &namespaces {
                        for prefix in &prefix_pool {
                            let page_lim = 1 + (rng.next_u64() % 4) as u32;
                            let s_all = scan_all(&sqlite, ns, prefix.clone(), page_lim).await;
                            let m_all = scan_all(&mem, ns, prefix.clone(), page_lim).await;
                            assert_eq!(
                                s_all, m_all,
                                "scan_range mismatch (seed={seed}, step={step}, ns={ns:?}, prefix={prefix:?}, lim={page_lim})"
                            );
                        }
                    }
                    let s_ids: BTreeSet<_> = sqlite
                        .list_blob_chunk_ids()
                        .await
                        .expect("sl")
                        .into_iter()
                        .collect();
                    let m_ids: BTreeSet<_> = mem
                        .list_blob_chunk_ids()
                        .await
                        .expect("ml")
                        .into_iter()
                        .collect();
                    assert_eq!(s_ids, m_ids, "blob id set mismatch (seed={seed})");
                    for &cid in &s_ids {
                        assert_eq!(
                            sqlite.get_blob_chunk(cid).await.expect("sgb"),
                            mem.get_blob_chunk(cid).await.expect("mgb"),
                            "blob payload mismatch for {cid:?} (seed={seed})"
                        );
                    }
                }
            }

            drop(sqlite);
            let _ = std::fs::remove_dir_all(&dir);
                });
            }));
        }
        for handle in handles {
            handle.join().expect("seed thread");
        }
    });
}

#[cfg(unix)]
#[tokio::test]
async fn sqlite_exclusive_writer_lock_and_sidecar_symlink_clobber_torture() {
    use std::os::unix::fs::{PermissionsExt, symlink};

    // 1. Exclusive writer lock MUST reject concurrent second opener with HalError::Busy!
    {
        let dir = fresh_temp_dir("lock");
        // Pre-plant a loose 0o644 lock file -> open MUST tighten it to 0o600!
        std::fs::write(dir.join("substrate.lock"), b"").expect("pre lock");
        std::fs::set_permissions(
            dir.join("substrate.lock"),
            std::fs::Permissions::from_mode(0o644),
        )
        .expect("chmod 644");

        let s1 = SqliteRawStore::open(&dir).expect("first opener");
        let lock_mode = std::fs::symlink_metadata(dir.join("substrate.lock"))
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            lock_mode, 0o600,
            "pre-existing substrate.lock with 0o644 must be tightened to 0o600"
        );

        let second = SqliteRawStore::open(&dir);
        assert!(
            matches!(second, Err(HalError::Busy(_))),
            "concurrent second writer MUST fail with HalError::Busy"
        );
        drop(s1);

        // Once first writer drops, reopening MUST succeed cleanly.
        let s2 = SqliteRawStore::open(&dir).expect("reopen after drop");
        drop(s2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // 2. Pre-planted symlink at `substrate.sqlite3-wal`, `substrate.sqlite3-shm`, or `substrate.lock`
    // MUST fail closed BEFORE SQLite opens/clobbers the decoy file!
    for sidecar_name in [
        "substrate.sqlite3-wal",
        "substrate.sqlite3-shm",
        "substrate.lock",
    ] {
        let dir = fresh_temp_dir("symlink-sidecar");
        let decoy = dir.join("victim.txt");
        std::fs::write(&decoy, "DO-NOT-CLOBBER").expect("decoy");
        symlink(&decoy, dir.join(sidecar_name)).expect("symlink");

        let res = SqliteRawStore::open(&dir);
        assert!(
            res.is_err(),
            "symlink at {sidecar_name} MUST cause SqliteRawStore::open to fail closed"
        );
        assert_eq!(
            std::fs::read_to_string(&decoy).expect("read decoy"),
            "DO-NOT-CLOBBER",
            "symlink at {sidecar_name} MUST NOT be followed or clobbered during open!"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[tokio::test]
async fn sqlite_corruption_foreign_db_and_truncated_wal_torture() {
    // 1. Foreign non-empty SQLite DB (default application_id=0, user_version=0) MUST be rejected!
    {
        let dir = fresh_temp_dir("foreign-db");
        let db_path = dir.join("substrate.sqlite3");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("raw open");
            conn.execute_batch("CREATE TABLE unrelated_app_data (id INTEGER PRIMARY KEY, body TEXT); INSERT INTO unrelated_app_data VALUES (1, 'precious');")
                .expect("create foreign table");
        }
        assert!(
            SqliteRawStore::open(&dir).is_err(),
            "foreign non-empty SQLite DB with app_id=0/user_version=0 MUST be rejected fail-closed"
        );
        // Verify we did NOT stamp application_id or create kv_store in the foreign DB!
        let conn = rusqlite::Connection::open(&db_path).expect("reopen foreign");
        let app_id: u32 = conn
            .pragma_query_value(None, "application_id", |r| r.get(0))
            .expect("app_id");
        assert_eq!(app_id, 0, "foreign DB header must remain untouched");
        let _ = std::fs::remove_dir_all(&dir);
    }

    // 2. Wrong application_id / user_version MUST be rejected!
    {
        let dir = fresh_temp_dir("wrong-ver");
        let db_path = dir.join("substrate.sqlite3");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("raw open");
            conn.execute_batch("PRAGMA application_id = 12345; PRAGMA user_version = 99;")
                .expect("pragma");
        }
        assert!(SqliteRawStore::open(&dir).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    // 3. Corrupt garbage bytes at substrate.sqlite3 MUST fail closed!
    {
        let dir = fresh_temp_dir("corrupt-hdr");
        std::fs::write(
            dir.join("substrate.sqlite3"),
            vec![0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01],
        )
        .expect("write junk");
        assert!(
            SqliteRawStore::open(&dir).is_err(),
            "corrupted sqlite header must fail closed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // 4. Crash-truncated trailing WAL frame MUST NOT lose previously flushed durable commits!
    {
        let dir = fresh_temp_dir("wal-trunc");
        let ns = KvNamespace::Kernel(1);
        let cid = BlobChunkId::from_bytes([0x42; 32]);
        {
            let store = SqliteRawStore::open(&dir).expect("open");
            store
                .commit_batch(vec![KvWriteOp::Put {
                    ns,
                    key: b"durable-key".to_vec(),
                    value: Bytes::from_static(b"durable-value-1"),
                }])
                .await
                .expect("commit1");
            store
                .put_blob_chunk(cid, Bytes::from_static(b"durable-blob-payload"))
                .await
                .expect("put blob");
            store.flush_durable().await.expect("flush");
        }
        // Simulate torn/partial trailing bytes appended to `-wal` during sudden power loss.
        let wal_path = dir.join("substrate.sqlite3-wal");
        if wal_path.exists() {
            let mut existing = std::fs::read(&wal_path).expect("read wal");
            existing.extend_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0xEE]);
            std::fs::write(&wal_path, existing).expect("append torn tail");
        }
        let reopened = SqliteRawStore::open(&dir).expect("reopen after torn wal tail");
        assert_eq!(
            reopened.get(ns, b"durable-key").await.expect("get"),
            Some(Bytes::from_static(b"durable-value-1")),
            "durable KV commit must survive torn trailing WAL frame"
        );
        assert_eq!(
            reopened.get_blob_chunk(cid).await.expect("get blob"),
            Some(Bytes::from_static(b"durable-blob-payload")),
            "durable blob chunk must survive torn trailing WAL frame"
        );
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // 5. Corrupt non-64-hex blob filename MUST return Err(Corrupt) fail-closed (zero panic)!
    {
        let dir = fresh_temp_dir("corrupt-chunk-id");
        {
            let store = SqliteRawStore::open(&dir).expect("open");
            store.flush_durable().await.expect("flush");
        }
        {
            let bad_shard = dir.join("blobs").join("01").join("02");
            std::fs::create_dir_all(&bad_shard).expect("mkdir shard");
            std::fs::write(bad_shard.join("0102bad"), b"bad").expect("write corrupt chunk file");
        }
        let store = SqliteRawStore::open(&dir).expect("reopen");
        assert!(
            matches!(store.list_blob_chunk_ids().await, Err(HalError::Corrupt(_))),
            "corrupt chunk filename must fail closed with Corrupt instead of panicking"
        );
        drop(store);
        let _ = std::fs::remove_dir_all(&dir);
    }

    // 6. Zero-write version gate: opening a user_version=2 non-WAL DB leaves file untouched & no -wal created.
    {
        let dir = fresh_temp_dir("zero-write-v2");
        let db_path = dir.join("substrate.sqlite3");
        {
            let conn = rusqlite::Connection::open(&db_path).expect("raw open");
            conn.execute_batch(
                "PRAGMA journal_mode=DELETE;
                 PRAGMA application_id = 0x53504B4E;
                 PRAGMA user_version = 2;
                 CREATE TABLE future_v2 (k BLOB PRIMARY KEY);",
            )
            .expect("seed v2");
        }
        let before_bytes = std::fs::read(&db_path).expect("read v2 before");
        let err = SqliteRawStore::open(&dir);
        assert!(
            matches!(err, Err(HalError::VersionTooNew { .. })),
            "user_version=2 must report VersionTooNew"
        );
        let after_bytes = std::fs::read(&db_path).expect("read v2 after");
        assert_eq!(
            before_bytes, after_bytes,
            "rejecting user_version=2 MUST NOT modify a single byte of the DB file"
        );
        assert!(
            !dir.join("substrate.sqlite3-wal").exists(),
            "rejecting user_version=2 MUST NOT create a WAL sidecar"
        );
        assert!(
            !dir.join("blobs").exists(),
            "rejecting user_version=2 MUST NOT create blobs/ directory"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    // 7. Paginated blob listing + stale `.tmp.` sweep on open.
    {
        let dir = fresh_temp_dir("blob-pages-and-tmp");
        let ids: Vec<BlobChunkId> = [0x00u8, 0x01, 0x01, 0x7F, 0xFE, 0xFF]
            .into_iter()
            .enumerate()
            .map(|(i, b0)| {
                let mut raw = [b0; 32];
                raw[1] = u8::try_from(i).expect("u8");
                raw[31] = u8::try_from(i).expect("u8");
                BlobChunkId::from_bytes(raw)
            })
            .collect();
        {
            let store = SqliteRawStore::open(&dir).expect("open");
            let batch: Vec<(BlobChunkId, Bytes)> = ids
                .iter()
                .enumerate()
                .map(|(i, &id)| (id, Bytes::from(vec![0xAB; 16 + i])))
                .collect();
            store.put_blob_chunks(batch).await.expect("put chunks");
            // Plant a crash-orphaned staging temp file inside blobs/.staging.
            let stale_tmp = dir.join("blobs").join(".staging").join(".000000.tmp.999.1");
            std::fs::write(&stale_tmp, b"partial-crash").expect("write stale tmp");
            assert!(stale_tmp.exists());
        }
        let reopened = SqliteRawStore::open(&dir).expect("reopen sweeps tmp");
        assert!(
            !dir.join("blobs")
                .join(".staging")
                .join(".000000.tmp.999.1")
                .exists(),
            "reopen must sweep stale staging temp files"
        );
        assert!(reopened.has_any_blob_chunks().await.expect("has_any"));
        let mut paged = Vec::new();
        let mut cursor = None;
        let page_limit = NonZeroU32::new(2).expect("nz");
        loop {
            let page = reopened
                .list_blob_chunks_page(cursor, page_limit)
                .await
                .expect("page");
            let (entries, next) = page.into_parts();
            assert!(entries.len() <= 2);
            paged.extend(entries);
            match next {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        let all = reopened.list_blob_chunk_sizes().await.expect("all sizes");
        assert_eq!(paged, all, "paginated blob listing must match full scan");
        assert_eq!(paged.len(), ids.len());

        // Deleting all chunks must immediately delete physical files and report has_any == false.
        reopened.delete_blob_chunks(&ids).await.expect("del all");
        assert!(!reopened.has_any_blob_chunks().await.expect("empty"));
        for id in &ids {
            let h = hex::encode(id.as_bytes());
            assert!(
                !dir.join("blobs")
                    .join(&h[0..2])
                    .join(&h[2..4])
                    .join(&h)
                    .exists(),
                "deleted blob file must be unlinked from filesystem immediately"
            );
        }
        drop(reopened);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn sqlite_delete_range_differential_bounds_and_reopen_torture() {
    std::thread::scope(|scope| {
        let mut handles = Vec::new();
        for seed in 1u64..=10 {
            handles.push(scope.spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .expect("current_thread runtime");
                rt.block_on(async move {
            let namespaces = [
                KvNamespace::Kernel(1),
                KvNamespace::Kernel(5),
                KvNamespace::Fabric(0),
            ];
            let key_pool: Vec<Vec<u8>> = vec![
                vec![],
                vec![0x00],
                vec![0x00, 0x00],
                vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01],
                vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02],
                vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05],
                vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09],
                vec![0x00, 0xFF],
                vec![0x01, 0x00],
                vec![0x01, 0xFF],
                vec![0x7F, 0xFF],
                vec![0xFE],
                vec![0xFF],
                vec![0xFF, 0x00],
                vec![0xFF, 0xFF],
            ];

            let mut rng = XorShift64::new(seed * 0xA24B_AED4 + 17);
            let dir = fresh_temp_dir("del-range");
            let mut sqlite = SqliteRawStore::open(&dir).expect("open sqlite");
            let mem = InMemoryRawStore::new();

            for step in 0..60u32 {
                match rng.next_usize(4) {
                    0 | 1 => {
                        // Populate keys across multiple namespaces
                        let n = 1 + rng.next_usize(6);
                        let mut ops = Vec::with_capacity(n);
                        for _ in 0..n {
                            let ns = namespaces[rng.next_usize(namespaces.len())];
                            let key = key_pool[rng.next_usize(key_pool.len())].clone();
                            let val = Bytes::from(vec![
                                u8::try_from(rng.next_u64() & 0xFF).expect("u8");
                                12
                            ]);
                            ops.push(KvWriteOp::Put {
                                ns,
                                key,
                                value: val,
                            });
                        }
                        sqlite.commit_batch(ops.clone()).await.expect("sql put");
                        mem.commit_batch(ops).await.expect("mem put");
                    }
                    2 => {
                        // Differential inclusive delete_range (including start == end and start > end!)
                        let ns = namespaces[rng.next_usize(namespaces.len())];
                        let start = key_pool[rng.next_usize(key_pool.len())].clone();
                        let end = key_pool[rng.next_usize(key_pool.len())].clone();
                        let s_del = sqlite
                            .delete_range(ns, start.clone(), end.clone())
                            .await
                            .expect("sql delete_range");
                        let m_del = mem
                            .delete_range(ns, start.clone(), end.clone())
                            .await
                            .expect("mem delete_range");
                        assert_eq!(
                            s_del, m_del,
                            "delete_range count mismatch (seed={seed}, step={step}, ns={ns:?}, start={start:?}, end={end:?})"
                        );
                    }
                    _ => {
                        // Flush durable + close + reopen SQLite to verify range deletes persisted cleanly
                        sqlite.flush_durable().await.expect("sql flush");
                        mem.flush_durable().await.expect("mem flush");
                        drop(sqlite);
                        sqlite = SqliteRawStore::open(&dir).expect("reopen sqlite");
                    }
                }

                if step % 10 == 9 {
                    for &ns in &namespaces {
                        let s_all = scan_all(&sqlite, ns, Vec::new(), 3).await;
                        let m_all = scan_all(&mem, ns, Vec::new(), 3).await;
                        assert_eq!(
                            s_all, m_all,
                            "post-delete_range scan mismatch (seed={seed}, step={step}, ns={ns:?})"
                        );
                    }
                }
            }

            // Explicit boundary check: start > end is a zero-deletion no-op, start == end deletes single key,
            // and cross-namespace siblings remain completely untouched.
            let k_a = vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
            let k_b = vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02];
            let setup = vec![
                KvWriteOp::Put {
                    ns: KvNamespace::Kernel(1),
                    key: k_a.clone(),
                    value: Bytes::from_static(b"wal-1"),
                },
                KvWriteOp::Put {
                    ns: KvNamespace::Kernel(1),
                    key: k_b.clone(),
                    value: Bytes::from_static(b"wal-2"),
                },
                KvWriteOp::Put {
                    ns: KvNamespace::Kernel(5),
                    key: k_a.clone(),
                    value: Bytes::from_static(b"cold-1"),
                },
            ];
            sqlite.commit_batch(setup.clone()).await.expect("setup sql");
            mem.commit_batch(setup).await.expect("setup mem");

            assert_eq!(
                sqlite
                    .delete_range(KvNamespace::Kernel(1), k_b.clone(), k_a.clone())
                    .await
                    .expect("inverted sql"),
                0
            );
            assert_eq!(
                mem.delete_range(KvNamespace::Kernel(1), k_b.clone(), k_a.clone())
                    .await
                    .expect("inverted mem"),
                0
            );
            assert_eq!(
                sqlite
                    .delete_range(KvNamespace::Kernel(1), k_a.clone(), k_a.clone())
                    .await
                    .expect("single sql"),
                1
            );
            assert_eq!(
                mem.delete_range(KvNamespace::Kernel(1), k_a.clone(), k_a.clone())
                    .await
                    .expect("single mem"),
                1
            );
            sqlite.flush_durable().await.expect("flush");
            drop(sqlite);
            let reopened = SqliteRawStore::open(&dir).expect("reopen");
            assert_eq!(
                reopened.get(KvNamespace::Kernel(1), &k_a).await.expect("g"),
                None
            );
            assert_eq!(
                reopened.get(KvNamespace::Kernel(1), &k_b).await.expect("g"),
                Some(Bytes::from_static(b"wal-2"))
            );
            assert_eq!(
                reopened.get(KvNamespace::Kernel(5), &k_a).await.expect("g"),
                Some(Bytes::from_static(b"cold-1"))
            );

            drop(reopened);
            let _ = std::fs::remove_dir_all(&dir);
                });
            }));
        }
        for handle in handles {
            handle.join().expect("seed thread");
        }
    });
}
