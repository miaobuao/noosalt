//! Content-addressed native filesystem blob store (`<store_dir>/blobs/<aa>/<bb>/<64-hex>`).
//!
//! Storing FastCDC encrypted chunks directly in a 2-level hex-sharded directory tree instead of
//! SQLite rows eliminates WAL 2x write amplification, B-Tree overflow page fragmentation, and
//! full-disk vacuum deadlocks (`unlink` immediately reclaims OS disk space).
//!
//! Durability & safety guarantees:
//! - Atomic staging: writes to `<blobs>/.staging/.<hex>.tmp.<pid>.<seq>` (mode `0o600`,
//!   `O_NOFOLLOW | O_CLOEXEC` on Unix), calls `sync_all()`, atomically `rename()`s to
//!   `<aa>/<bb>/<64-hex>`, and `fsync()`s touched shard dirs.
//! - Rejects symlinks and non-regular files on read/write/scan (`O_NOFOLLOW` + `symlink_metadata`).
//! - Lexicographic traversal over `00..=ff / 00..=ff / <64-hex>` matches exact ascending
//!   `BlobChunkId` byte order for O(limit) paginated scanning (`list_page`), pruning shards
//!   against the cursor before descending.
//! - Sweeps crash-orphaned staging files in `.staging/` on `open()` in O(in-flight crashes).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{Read, Write};
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use node_substrate::hal::{BlobChunkId, BlobChunkPage, HalError};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
const STAGING_DIR_NAME: &str = ".staging";

pub(crate) struct FsBlobStore {
    root: PathBuf,
    staging_dir: PathBuf,
}

pub(crate) fn map_fs_io_err(context: &str, err: std::io::Error) -> HalError {
    if is_disk_full_io_err(&err) {
        return HalError::DiskFull(format!("{context}: {err}"));
    }
    HalError::Store(format!("{context}: {err}"))
}

fn is_disk_full_io_err(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::StorageFull {
        return true;
    }
    #[cfg(unix)]
    if let Some(code) = err.raw_os_error() {
        let errno = rustix::io::Errno::from_raw_os_error(code);
        if errno == rustix::io::Errno::NOSPC || errno == rustix::io::Errno::DQUOT {
            return true;
        }
    }
    #[cfg(windows)]
    if let Some(code) = err.raw_os_error() {
        // ERROR_HANDLE_DISK_FULL (39), ERROR_DISK_FULL (112)
        if code == 39 || code == 112 {
            return true;
        }
    }
    false
}

fn sync_dir(dir: &Path) -> Result<(), HalError> {
    #[cfg(unix)]
    {
        let f = File::open(dir).map_err(|e| map_fs_io_err("open blob dir for fsync", e))?;
        f.sync_all()
            .map_err(|e| map_fs_io_err("fsync blob dir", e))?;
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
    }
    Ok(())
}

fn ensure_private_dir(path: &Path) -> Result<bool, HalError> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(HalError::Corrupt(
                    "blob shard path is a symlink or non-directory".into(),
                ));
            }
            Ok(false)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            std::fs::create_dir(path).map_err(|err| map_fs_io_err("create blob dir", err))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
                    .map_err(|err| map_fs_io_err("chmod 0o700 blob dir", err))?;
            }
            Ok(true)
        }
        Err(e) => Err(map_fs_io_err("stat blob dir", e)),
    }
}

fn is_two_hex_lower(name: &str) -> bool {
    name.len() == 2
        && name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_staging_temp_name(name: &str) -> bool {
    name.starts_with('.') && name.contains(".tmp.")
}

fn parse_chunk_filename(name: &str, aa: &str, bb: &str) -> Result<BlobChunkId, HalError> {
    if name.len() != 64
        || !name
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(HalError::Corrupt(format!(
            "corrupt blob filename '{name}' in shard {aa}/{bb}"
        )));
    }
    if &name[0..2] != aa || &name[2..4] != bb {
        return Err(HalError::Corrupt(format!(
            "blob filename '{name}' placed in mismatched shard {aa}/{bb}"
        )));
    }
    let raw = hex::decode(name)
        .map_err(|_| HalError::Corrupt(format!("corrupt hex blob filename '{name}'")))?;
    let arr: [u8; 32] = raw
        .try_into()
        .map_err(|_| HalError::Corrupt("corrupt 32B chunk_id in blob dir".into()))?;
    Ok(BlobChunkId::from_bytes(arr))
}

impl FsBlobStore {
    pub(crate) fn open(store_dir: &Path) -> Result<Self, HalError> {
        let root = store_dir.join("blobs");
        let created = ensure_private_dir(&root)?;
        if created {
            sync_dir(store_dir)?;
        }
        let staging_dir = root.join(STAGING_DIR_NAME);
        let staging_created = ensure_private_dir(&staging_dir)?;
        if staging_created {
            sync_dir(&root)?;
        }
        let store = Self { root, staging_dir };
        store.sweep_stale_temps()?;
        Ok(store)
    }

    fn shard_paths(&self, id: BlobChunkId) -> (PathBuf, PathBuf, PathBuf, String) {
        let name = hex::encode(id.as_bytes());
        let l1 = self.root.join(&name[0..2]);
        let l2 = l1.join(&name[2..4]);
        let file = l2.join(&name);
        (l1, l2, file, name)
    }

    fn sweep_stale_temps(&self) -> Result<(), HalError> {
        let Ok(entries) = std::fs::read_dir(&self.staging_dir) else {
            return Ok(());
        };
        let mut swept = false;
        for f in entries.flatten() {
            if let Some(name) = f.file_name().to_str()
                && is_staging_temp_name(name)
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup of interrupted staging temp file on open"
                )]
                let _ = std::fs::remove_file(f.path());
                swept = true;
            }
        }
        if swept {
            sync_dir(&self.staging_dir)?;
        }
        Ok(())
    }

    pub(crate) fn put_chunks(&self, chunks: &[(BlobChunkId, Bytes)]) -> Result<(), HalError> {
        if chunks.is_empty() {
            return Ok(());
        }
        let mut dirs_to_sync: BTreeSet<PathBuf> = BTreeSet::new();
        for (id, bytes) in chunks {
            let (l1, l2, final_path, name) = self.shard_paths(*id);

            // Refuse to overwrite a pre-planted symlink or non-regular file at the destination.
            // Always stage + atomically rename on explicit puts so bit-rot healing and overwrites
            // of same-length chunks succeed cleanly.
            match std::fs::symlink_metadata(&final_path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        return Err(HalError::Corrupt(
                            "refusing symlink or non-regular file at blob chunk path".into(),
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(map_fs_io_err("stat blob destination path", e)),
            }

            if ensure_private_dir(&l1)? {
                dirs_to_sync.insert(self.root.clone());
            }
            if ensure_private_dir(&l2)? {
                dirs_to_sync.insert(l1.clone());
            }

            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_path = self
                .staging_dir
                .join(format!(".{name}.tmp.{}.{seq}", std::process::id()));
            let write_res = write_and_sync_temp_file(&tmp_path, bytes);
            if let Err(err) = write_res {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort removal of failed temp staging file"
                )]
                let _ = std::fs::remove_file(&tmp_path);
                return Err(err);
            }
            if let Err(err) = std::fs::rename(&tmp_path, &final_path) {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort removal of temp file after failed atomic rename"
                )]
                let _ = std::fs::remove_file(&tmp_path);
                return Err(map_fs_io_err("rename blob chunk into place", err));
            }
            dirs_to_sync.insert(l2);
            dirs_to_sync.insert(self.staging_dir.clone());
        }
        for dir in dirs_to_sync {
            sync_dir(&dir)?;
        }
        Ok(())
    }

    pub(crate) fn get_chunk(&self, id: BlobChunkId) -> Result<Option<Bytes>, HalError> {
        let (_, _, path, _) = self.shard_paths(id);
        #[cfg(unix)]
        {
            use rustix::fs::{FileType, Mode, OFlags, fstat, open};
            let fd = match open(
                &path,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            ) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::NOENT) => return Ok(None),
                Err(rustix::io::Errno::LOOP) => {
                    return Err(HalError::Corrupt(
                        "refusing symlink at blob chunk path".into(),
                    ));
                }
                Err(e) => {
                    return Err(map_fs_io_err(
                        "open blob chunk",
                        std::io::Error::from_raw_os_error(e.raw_os_error()),
                    ));
                }
            };
            let st = fstat(&fd).map_err(|e| {
                map_fs_io_err(
                    "fstat blob chunk",
                    std::io::Error::from_raw_os_error(e.raw_os_error()),
                )
            })?;
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                return Err(HalError::Corrupt(
                    "non-regular file at blob chunk path".into(),
                ));
            }
            let mut file = File::from(fd);
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)
                .map_err(|e| map_fs_io_err("read blob chunk", e))?;
            Ok(Some(Bytes::from(buf)))
        }
        #[cfg(not(unix))]
        {
            match std::fs::symlink_metadata(&path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        return Err(HalError::Corrupt(
                            "refusing symlink or non-regular file at blob chunk path".into(),
                        ));
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(map_fs_io_err("stat blob chunk", e)),
            }
            let mut file = File::open(&path).map_err(|e| map_fs_io_err("open blob chunk", e))?;
            let mut buf = Vec::new();
            file.read_to_end(&mut buf)
                .map_err(|e| map_fs_io_err("read blob chunk", e))?;
            Ok(Some(Bytes::from(buf)))
        }
    }

    pub(crate) fn has_chunks(
        &self,
        ids: &[BlobChunkId],
    ) -> Result<BTreeSet<BlobChunkId>, HalError> {
        Ok(self.chunk_sizes(ids)?.into_keys().collect())
    }

    pub(crate) fn chunk_sizes(
        &self,
        ids: &[BlobChunkId],
    ) -> Result<BTreeMap<BlobChunkId, u64>, HalError> {
        let mut present = BTreeMap::new();
        for &id in ids {
            let (_, _, path, _) = self.shard_paths(id);
            match std::fs::symlink_metadata(&path) {
                Ok(meta) if !meta.file_type().is_symlink() && meta.is_file() => {
                    present.insert(id, meta.len());
                }
                Ok(_) => {
                    return Err(HalError::Corrupt(
                        "refusing symlink or non-regular file at blob chunk path".into(),
                    ));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(map_fs_io_err("stat blob chunk", e)),
            }
        }
        Ok(present)
    }

    pub(crate) fn delete_chunks(&self, ids: &[BlobChunkId]) -> Result<(), HalError> {
        if ids.is_empty() {
            return Ok(());
        }
        let mut dirs_to_sync: BTreeSet<PathBuf> = BTreeSet::new();
        for &id in ids {
            let (_, l2, path, _) = self.shard_paths(id);
            match std::fs::remove_file(&path) {
                Ok(()) => {
                    dirs_to_sync.insert(l2);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(map_fs_io_err("unlink blob chunk", e)),
            }
        }
        for dir in dirs_to_sync {
            sync_dir(&dir)?;
        }
        Ok(())
    }

    pub(crate) fn list_page(
        &self,
        cursor: Option<BlobChunkId>,
        limit: NonZeroU32,
    ) -> Result<BlobChunkPage, HalError> {
        let max = usize::try_from(limit.get()).unwrap_or(usize::MAX);
        let cursor_hex = cursor.map(|c| hex::encode(c.as_bytes()));
        let cursor_aa = cursor_hex.as_deref().map(|h| &h[0..2]);
        let cursor_bb = cursor_hex.as_deref().map(|h| &h[2..4]);

        let mut l1_names = Vec::new();
        for entry in
            std::fs::read_dir(&self.root).map_err(|e| map_fs_io_err("read blobs dir", e))?
        {
            let entry = entry.map_err(|e| map_fs_io_err("read blobs entry", e))?;
            let fname = entry.file_name();
            let Some(name) = fname.to_str() else {
                return Err(HalError::Corrupt("non-utf8 entry in blobs dir".into()));
            };
            if name == STAGING_DIR_NAME || is_staging_temp_name(name) {
                continue;
            }
            if !is_two_hex_lower(name) {
                return Err(HalError::Corrupt(format!(
                    "unexpected entry '{name}' in blobs root"
                )));
            }
            if let Some(caa) = cursor_aa
                && name < caa
            {
                continue;
            }
            let meta = std::fs::symlink_metadata(entry.path())
                .map_err(|e| map_fs_io_err("stat blob l1 shard", e))?;
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Err(HalError::Corrupt(format!(
                    "blob l1 shard '{name}' is not a regular directory"
                )));
            }
            l1_names.push(name.to_owned());
        }
        l1_names.sort();

        let mut out = Vec::with_capacity(max.min(256));
        let mut has_more = false;

        'outer: for aa in l1_names {
            let l1_path = self.root.join(&aa);
            let mut l2_names = Vec::new();
            for entry in
                std::fs::read_dir(&l1_path).map_err(|e| map_fs_io_err("read blob l1 shard", e))?
            {
                let entry = entry.map_err(|e| map_fs_io_err("read blob l2 entry", e))?;
                let fname = entry.file_name();
                let Some(name) = fname.to_str() else {
                    return Err(HalError::Corrupt("non-utf8 entry in blob l1 shard".into()));
                };
                if is_staging_temp_name(name) {
                    continue;
                }
                if !is_two_hex_lower(name) {
                    return Err(HalError::Corrupt(format!(
                        "unexpected entry '{name}' in blob shard {aa}"
                    )));
                }
                if let (Some(caa), Some(cbb)) = (cursor_aa, cursor_bb)
                    && aa.as_str() == caa
                    && name < cbb
                {
                    continue;
                }
                let meta = std::fs::symlink_metadata(entry.path())
                    .map_err(|e| map_fs_io_err("stat blob l2 shard", e))?;
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(HalError::Corrupt(format!(
                        "blob l2 shard '{aa}/{name}' is not a regular directory"
                    )));
                }
                l2_names.push(name.to_owned());
            }
            l2_names.sort();

            for bb in l2_names {
                let l2_path = l1_path.join(&bb);
                let mut items: Vec<(BlobChunkId, u64)> = Vec::new();
                for entry in std::fs::read_dir(&l2_path)
                    .map_err(|e| map_fs_io_err("read blob l2 shard", e))?
                {
                    let entry = entry.map_err(|e| map_fs_io_err("read blob file entry", e))?;
                    let fname = entry.file_name();
                    let Some(name) = fname.to_str() else {
                        return Err(HalError::Corrupt("non-utf8 filename in blob shard".into()));
                    };
                    if is_staging_temp_name(name) {
                        continue;
                    }
                    let cid = parse_chunk_filename(name, &aa, &bb)?;
                    let meta = std::fs::symlink_metadata(entry.path())
                        .map_err(|e| map_fs_io_err("stat blob chunk file", e))?;
                    if meta.file_type().is_symlink() || !meta.is_file() {
                        return Err(HalError::Corrupt(format!(
                            "blob entry '{aa}/{bb}/{name}' is not a regular file"
                        )));
                    }
                    items.push((cid, meta.len()));
                }
                items.sort_unstable_by_key(|(id, _)| *id);

                for (cid, len) in items {
                    if let Some(after) = cursor
                        && cid <= after
                    {
                        continue;
                    }
                    if out.len() < max {
                        out.push((cid, len));
                    } else {
                        has_more = true;
                        break 'outer;
                    }
                }
            }
        }

        Ok(BlobChunkPage::new(out, has_more))
    }

    pub(crate) fn list_all_sizes(&self) -> Result<Vec<(BlobChunkId, u64)>, HalError> {
        let mut all = Vec::new();
        let mut cursor = None;
        let page_limit = NonZeroU32::MIN.saturating_add(1023);
        loop {
            let (entries, next) = self.list_page(cursor, page_limit)?.into_parts();
            all.extend(entries);
            match next {
                Some(c) => cursor = Some(c),
                None => break,
            }
        }
        Ok(all)
    }

    pub(crate) fn list_all_ids(&self) -> Result<Vec<BlobChunkId>, HalError> {
        Ok(self
            .list_all_sizes()?
            .into_iter()
            .map(|(id, _)| id)
            .collect())
    }
}

fn write_and_sync_temp_file(path: &Path, bytes: &[u8]) -> Result<(), HalError> {
    #[cfg(unix)]
    let mut file = {
        use rustix::fs::{Mode, OFlags, open};
        let fd = open(
            path,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|e| {
            map_fs_io_err(
                "create blob staging file",
                std::io::Error::from_raw_os_error(e.raw_os_error()),
            )
        })?;
        File::from(fd)
    };
    #[cfg(not(unix))]
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|e| map_fs_io_err("create blob staging file", e))?;

    file.write_all(bytes)
        .map_err(|e| map_fs_io_err("write blob staging file", e))?;
    file.sync_all()
        .map_err(|e| map_fs_io_err("fsync blob staging file", e))?;
    Ok(())
}
