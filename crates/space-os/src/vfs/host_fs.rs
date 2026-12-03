//! Plan 9 capability VFS backend for host OS files and directories (`HostFileBackend`).
//!
//! Security & streaming invariants:
//! - Two mutually exclusive capability scopes:
//!   - [`HostFileBackend::open_single_file`]: pins ONLY one file inside its parent directory.
//!     NEVER enumerates the parent directory, NEVER exposes siblings, and forbids `mkdir`/`remove`/`rename`.
//!   - [`HostFileBackend::open_directory`]: pins one chosen directory root and traverses segments
//!     strictly step-by-step without following symlinks (`O_NOFOLLOW` on Unix via `rustix::fs::openat`,
//!     symlink/reparse rejection on Windows).
//! - Bounded-memory streaming:
//!   - [`VfsBackend::read_range`] seeks directly to `offset` and reads at most `len` bytes.
//!   - [`VfsBackend::begin_write_stream`] streams chunks directly to a sibling temp file
//!     (`.ns-part-<rand>`) via `O_CREAT | O_EXCL | O_NOFOLLOW`, `sync_data()`, and atomic rename on
//!     `commit()` (unlinking the temp file on `abort()` or `Drop`).
//! - Immediate revocation: calling [`HostFileBackend::revoke`] invalidates all subsequent reads,
//!   writes, and in-flight streaming write commits immediately.
#![cfg(not(target_arch = "wasm32"))]

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
#[cfg(not(unix))]
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use space_vfs::{
    ScopedFuture, VfsBackend, VfsDirEntry, VfsError, VfsNodeKind, VfsPath, VfsReadChunk,
    VfsSegment, VfsStat, VfsWriteStream, clamp_byte_range,
};

const TEMP_FILE_PREFIX: &str = ".ns-part-";
const MAX_SINGLE_SHOT_READ_BYTES: u64 = 64 * 1024 * 1024;
const MAX_RANGE_CHUNK_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(unix)]
use rustix::fd::OwnedFd;
#[cfg(unix)]
use rustix::fs::{
    AtFlags, CWD, Dir, FileType, Mode, OFlags, mkdirat, openat, renameat, statat, unlinkat,
};

fn map_io_err(err: std::io::Error) -> VfsError {
    match err.kind() {
        std::io::ErrorKind::NotFound => VfsError::NotFound,
        std::io::ErrorKind::PermissionDenied => VfsError::PermissionDenied,
        std::io::ErrorKind::AlreadyExists => VfsError::AlreadyExists,
        std::io::ErrorKind::IsADirectory => VfsError::IsADirectory,
        std::io::ErrorKind::NotADirectory => VfsError::NotADirectory,
        _ => VfsError::Backend(err.to_string()),
    }
}

#[cfg(unix)]
fn map_errno(err: rustix::io::Errno) -> VfsError {
    if err == rustix::io::Errno::NOENT {
        VfsError::NotFound
    } else if err == rustix::io::Errno::ACCESS
        || err == rustix::io::Errno::PERM
        || err == rustix::io::Errno::LOOP
    {
        VfsError::PermissionDenied
    } else if err == rustix::io::Errno::EXIST {
        VfsError::AlreadyExists
    } else if err == rustix::io::Errno::ISDIR {
        VfsError::IsADirectory
    } else if err == rustix::io::Errno::NOTDIR {
        VfsError::NotADirectory
    } else if err == rustix::io::Errno::ROFS {
        VfsError::ReadOnly
    } else {
        VfsError::Backend(std::io::Error::from(err).to_string())
    }
}

fn generate_temp_file_name() -> Result<String, VfsError> {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|_| VfsError::Backend("entropy unavailable".into()))?;
    Ok(format!("{TEMP_FILE_PREFIX}{}", hex::encode(rnd)))
}

#[cfg(unix)]
struct DirHandle {
    fd: OwnedFd,
}

#[cfg(unix)]
impl DirHandle {
    fn open_root(path: &Path) -> Result<Self, VfsError> {
        let fd = openat(
            CWD,
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(map_errno)?;
        Ok(Self { fd })
    }

    fn open_subdir(&self, seg: &str) -> Result<Self, VfsError> {
        let fd = openat(
            &self.fd,
            seg,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|err| {
            // Linux returns ENOTDIR (instead of ELOOP) when O_DIRECTORY | O_NOFOLLOW hits a symlink.
            if err == rustix::io::Errno::NOTDIR
                && let Ok(st) = statat(&self.fd, seg, AtFlags::SYMLINK_NOFOLLOW)
                && FileType::from_raw_mode(st.st_mode) == FileType::Symlink
            {
                return VfsError::PermissionDenied;
            }
            map_errno(err)
        })?;
        Ok(Self { fd })
    }

    fn try_clone(&self) -> Result<Self, VfsError> {
        let fd = openat(
            &self.fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(map_errno)?;
        Ok(Self { fd })
    }

    fn stat_entry(&self, name: &str) -> Result<(VfsNodeKind, u64), VfsError> {
        let st = statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW).map_err(map_errno)?;
        let ft = FileType::from_raw_mode(st.st_mode);
        match ft {
            FileType::RegularFile => {
                Ok((VfsNodeKind::File, u64::try_from(st.st_size).unwrap_or(0)))
            }
            FileType::Directory => Ok((VfsNodeKind::Directory, 0)),
            FileType::Symlink => Err(VfsError::PermissionDenied),
            _ => Err(VfsError::Unsupported),
        }
    }

    fn open_file_ro(&self, name: &str) -> Result<(File, u64), VfsError> {
        let fd = openat(
            &self.fd,
            name,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(map_errno)?;
        let file = File::from(fd);
        let meta = file.metadata().map_err(map_io_err)?;
        if meta.is_dir() {
            return Err(VfsError::IsADirectory);
        }
        if !meta.is_file() {
            return Err(VfsError::Unsupported);
        }
        Ok((file, meta.len()))
    }

    fn create_temp_file(&self) -> Result<(File, String), VfsError> {
        for _ in 0..8 {
            let tmp_name = generate_temp_file_name()?;
            match openat(
                &self.fd,
                tmp_name.as_str(),
                OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            ) {
                Ok(fd) => return Ok((File::from(fd), tmp_name)),
                Err(rustix::io::Errno::EXIST) => continue,
                Err(err) => return Err(map_errno(err)),
            }
        }
        Err(VfsError::Backend(
            "failed to allocate unique temp file".into(),
        ))
    }

    fn ensure_target_not_symlink_or_dir(&self, name: &str) -> Result<(), VfsError> {
        match statat(&self.fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) => {
                let ft = FileType::from_raw_mode(st.st_mode);
                match ft {
                    FileType::RegularFile => Ok(()),
                    FileType::Directory => Err(VfsError::IsADirectory),
                    FileType::Symlink => Err(VfsError::PermissionDenied),
                    _ => Err(VfsError::Unsupported),
                }
            }
            Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(err) => Err(map_errno(err)),
        }
    }

    fn commit_temp(&self, tmp_name: &str, target_name: &str) -> Result<(), VfsError> {
        self.ensure_target_not_symlink_or_dir(target_name)?;
        renameat(&self.fd, tmp_name, &self.fd, target_name).map_err(map_errno)
    }

    fn unlink_temp_best_effort(&self, tmp_name: &str) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of staging temp file"
        )]
        let _ = unlinkat(&self.fd, tmp_name, AtFlags::empty());
    }

    fn mkdir_child(&self, name: &str) -> Result<(), VfsError> {
        mkdirat(&self.fd, name, Mode::RWXU).map_err(map_errno)
    }

    fn remove_child(&self, name: &str) -> Result<(), VfsError> {
        let (kind, _) = self.stat_entry(name)?;
        match kind {
            VfsNodeKind::File => unlinkat(&self.fd, name, AtFlags::empty()).map_err(map_errno),
            VfsNodeKind::Directory => {
                unlinkat(&self.fd, name, AtFlags::REMOVEDIR).map_err(map_errno)
            }
            VfsNodeKind::AppendLog => Err(VfsError::Unsupported),
        }
    }

    fn rename_child_to(&self, from: &str, dst_dir: &Self, to: &str) -> Result<(), VfsError> {
        let _ = self.stat_entry(from)?;
        dst_dir.ensure_target_not_symlink_or_dir(to)?;
        renameat(&self.fd, from, &dst_dir.fd, to).map_err(map_errno)
    }

    fn list_children(&self, writable: bool) -> Result<Vec<VfsDirEntry>, VfsError> {
        let iter_fd = openat(
            &self.fd,
            ".",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(map_errno)?;
        let mut dir = Dir::new(iter_fd).map_err(map_errno)?;
        let mut out = Vec::new();
        while let Some(entry_res) = dir.read() {
            let entry = entry_res.map_err(map_errno)?;
            let Ok(name_str) = entry.file_name().to_str() else {
                continue;
            };
            if name_str == "." || name_str == ".." || name_str.starts_with(TEMP_FILE_PREFIX) {
                continue;
            }
            let Ok(seg) = VfsSegment::parse(name_str) else {
                continue;
            };
            let Ok((kind, size)) = self.stat_entry(seg.as_str()) else {
                continue;
            };
            out.push(VfsDirEntry {
                name: seg,
                kind,
                size,
                readonly: !writable,
                version_hex: None,
                resource_hex: None,
                entry_hex: None,
                write_policy: None,
                creator_user_hex: None,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }
}

#[cfg(not(unix))]
#[derive(Clone)]
struct DirHandle {
    root: PathBuf,
}

#[cfg(not(unix))]
impl DirHandle {
    fn open_root(path: &Path) -> Result<Self, VfsError> {
        let canon = std::fs::canonicalize(path).map_err(map_io_err)?;
        let meta = std::fs::symlink_metadata(&canon).map_err(map_io_err)?;
        if !meta.is_dir() {
            return Err(VfsError::NotADirectory);
        }
        Ok(Self { root: canon })
    }

    fn open_subdir(&self, seg: &str) -> Result<Self, VfsError> {
        let next = self.root.join(seg);
        let meta = std::fs::symlink_metadata(&next).map_err(map_io_err)?;
        if meta.file_type().is_symlink() {
            return Err(VfsError::PermissionDenied);
        }
        if !meta.is_dir() {
            return Err(VfsError::NotADirectory);
        }
        Ok(Self { root: next })
    }

    fn try_clone(&self) -> Result<Self, VfsError> {
        Ok(self.clone())
    }

    fn stat_entry(&self, name: &str) -> Result<(VfsNodeKind, u64), VfsError> {
        let p = self.root.join(name);
        let meta = std::fs::symlink_metadata(&p).map_err(map_io_err)?;
        if meta.file_type().is_symlink() {
            return Err(VfsError::PermissionDenied);
        }
        if meta.is_file() {
            Ok((VfsNodeKind::File, meta.len()))
        } else if meta.is_dir() {
            Ok((VfsNodeKind::Directory, 0))
        } else {
            Err(VfsError::Unsupported)
        }
    }

    fn open_file_ro(&self, name: &str) -> Result<(File, u64), VfsError> {
        let (kind, size) = self.stat_entry(name)?;
        if kind == VfsNodeKind::Directory {
            return Err(VfsError::IsADirectory);
        }
        let file = File::open(self.root.join(name)).map_err(map_io_err)?;
        Ok((file, size))
    }

    fn create_temp_file(&self) -> Result<(File, String), VfsError> {
        for _ in 0..8 {
            let tmp_name = generate_temp_file_name()?;
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(self.root.join(&tmp_name))
            {
                Ok(f) => return Ok((f, tmp_name)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(map_io_err(e)),
            }
        }
        Err(VfsError::Backend(
            "failed to allocate unique temp file".into(),
        ))
    }

    fn ensure_target_not_symlink_or_dir(&self, name: &str) -> Result<(), VfsError> {
        let p = self.root.join(name);
        match std::fs::symlink_metadata(&p) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    Err(VfsError::PermissionDenied)
                } else if meta.is_dir() {
                    Err(VfsError::IsADirectory)
                } else if meta.is_file() {
                    Ok(())
                } else {
                    Err(VfsError::Unsupported)
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(map_io_err(e)),
        }
    }

    fn commit_temp(&self, tmp_name: &str, target_name: &str) -> Result<(), VfsError> {
        self.ensure_target_not_symlink_or_dir(target_name)?;
        let src = self.root.join(tmp_name);
        let dst = self.root.join(target_name);
        match std::fs::rename(&src, &dst) {
            Ok(()) => Ok(()),
            Err(_) => {
                if dst.exists() {
                    std::fs::remove_file(&dst).map_err(map_io_err)?;
                }
                std::fs::rename(&src, &dst).map_err(map_io_err)
            }
        }
    }

    fn unlink_temp_best_effort(&self, tmp_name: &str) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of staging temp file"
        )]
        let _ = std::fs::remove_file(self.root.join(tmp_name));
    }

    fn mkdir_child(&self, name: &str) -> Result<(), VfsError> {
        std::fs::create_dir(self.root.join(name)).map_err(map_io_err)
    }

    fn remove_child(&self, name: &str) -> Result<(), VfsError> {
        let (kind, _) = self.stat_entry(name)?;
        match kind {
            VfsNodeKind::File => std::fs::remove_file(self.root.join(name)).map_err(map_io_err),
            VfsNodeKind::Directory => std::fs::remove_dir(self.root.join(name)).map_err(map_io_err),
            VfsNodeKind::AppendLog => Err(VfsError::Unsupported),
        }
    }

    fn rename_child_to(&self, from: &str, dst_dir: &Self, to: &str) -> Result<(), VfsError> {
        let _ = self.stat_entry(from)?;
        dst_dir.ensure_target_not_symlink_or_dir(to)?;
        std::fs::rename(self.root.join(from), dst_dir.root.join(to)).map_err(map_io_err)
    }

    fn list_children(&self, writable: bool) -> Result<Vec<VfsDirEntry>, VfsError> {
        let mut out = Vec::new();
        for entry_res in std::fs::read_dir(&self.root).map_err(map_io_err)? {
            let Ok(entry) = entry_res else { continue };
            let Some(name_str) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if name_str.starts_with(TEMP_FILE_PREFIX) {
                continue;
            }
            let Ok(seg) = VfsSegment::parse(&name_str) else {
                continue;
            };
            let Ok((kind, size)) = self.stat_entry(seg.as_str()) else {
                continue;
            };
            out.push(VfsDirEntry {
                name: seg,
                kind,
                size,
                readonly: !writable,
                version_hex: None,
                resource_hex: None,
                entry_hex: None,
                write_policy: None,
                creator_user_hex: None,
            });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }
}

enum HostCapabilityRoot {
    SingleFile {
        parent_dir: Arc<DirHandle>,
        file_name: VfsSegment,
        writable: bool,
        allow_create: bool,
    },
    Directory {
        root_dir: Arc<DirHandle>,
        writable: bool,
    },
}

/// Plan 9 host filesystem capability backend supporting anti-TOCTOU single-file and directory
/// mounts with bounded-memory range reads and atomic streaming writes.
pub struct HostFileBackend {
    root: Arc<HostCapabilityRoot>,
    revoked: Arc<AtomicBool>,
}

impl HostFileBackend {
    /// Pins strictly one host OS file inside its parent directory.
    ///
    /// Rejects symlinks, directories, or invalid segment names. Never exposes siblings or allows
    /// enumerating the parent directory.
    pub fn open_single_file(
        os_path: &Path,
        writable: bool,
        allow_create: bool,
    ) -> Result<(Self, VfsSegment), VfsError> {
        let raw_name = os_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or(VfsError::InvalidPath)?;
        let file_name = VfsSegment::parse(raw_name)?;
        let parent_os = os_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let parent_dir = Arc::new(DirHandle::open_root(parent_os)?);
        match parent_dir.stat_entry(file_name.as_str()) {
            Ok((VfsNodeKind::File, _)) => {}
            Ok((VfsNodeKind::Directory, _)) => return Err(VfsError::IsADirectory),
            Ok((VfsNodeKind::AppendLog, _)) => return Err(VfsError::Unsupported),
            Err(VfsError::NotFound) if writable && allow_create => {}
            Err(err) => return Err(err),
        }
        Ok((
            Self {
                root: Arc::new(HostCapabilityRoot::SingleFile {
                    parent_dir,
                    file_name: file_name.clone(),
                    writable,
                    allow_create,
                }),
                revoked: Arc::new(AtomicBool::new(false)),
            },
            file_name,
        ))
    }

    /// Pins one host OS directory subtree with symlink-free relative traversal.
    pub fn open_directory(os_path: &Path, writable: bool) -> Result<Self, VfsError> {
        let root_dir = Arc::new(DirHandle::open_root(os_path)?);
        Ok(Self {
            root: Arc::new(HostCapabilityRoot::Directory { root_dir, writable }),
            revoked: Arc::new(AtomicBool::new(false)),
        })
    }

    /// Returns a handle to the revocation flag so the process manager can immediately abort
    /// in-flight reads and writes upon unmount/revocation.
    pub fn revocation_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.revoked)
    }

    /// Immediately revokes this backend and any active streaming writes opened through it.
    pub fn revoke(&self) {
        self.revoked.store(true, Ordering::SeqCst);
    }

    fn ensure_not_revoked(&self) -> Result<(), VfsError> {
        if self.revoked.load(Ordering::SeqCst) {
            return Err(VfsError::PermissionDenied);
        }
        Ok(())
    }

    /// Helper to resolve `(parent_dir, leaf_name)` strictly inside a directory root.
    fn resolve_dir_parent_and_leaf(
        root_dir: &DirHandle,
        path: &VfsPath,
    ) -> Result<(DirHandle, String), VfsError> {
        let segments: Vec<&str> = path.segments().collect();
        if segments.is_empty() {
            return Err(VfsError::IsADirectory);
        }
        let mut cur = root_dir.try_clone()?;
        for &seg in &segments[..segments.len() - 1] {
            cur = cur.open_subdir(seg)?;
        }
        let leaf = segments[segments.len() - 1].to_owned();
        Ok((cur, leaf))
    }

    fn resolve_target_for_read(
        root: &HostCapabilityRoot,
        path: &VfsPath,
    ) -> Result<(DirHandle, String), VfsError> {
        match root {
            HostCapabilityRoot::SingleFile {
                parent_dir,
                file_name,
                ..
            } => {
                if path.is_root() {
                    return Err(VfsError::IsADirectory);
                }
                let mut segs = path.segments();
                if segs.next() != Some(file_name.as_str()) || segs.next().is_some() {
                    return Err(VfsError::NotFound);
                }
                Ok((parent_dir.try_clone()?, file_name.as_str().to_owned()))
            }
            HostCapabilityRoot::Directory { root_dir, .. } => {
                Self::resolve_dir_parent_and_leaf(root_dir, path)
            }
        }
    }

    fn resolve_target_for_write(
        root: &HostCapabilityRoot,
        path: &VfsPath,
    ) -> Result<(DirHandle, String), VfsError> {
        match root {
            HostCapabilityRoot::SingleFile {
                parent_dir,
                file_name,
                writable,
                ..
            } => {
                if !writable {
                    return Err(VfsError::ReadOnly);
                }
                if path.is_root() {
                    return Err(VfsError::IsADirectory);
                }
                let mut segs = path.segments();
                if segs.next() != Some(file_name.as_str()) || segs.next().is_some() {
                    return Err(VfsError::PermissionDenied);
                }
                Ok((parent_dir.try_clone()?, file_name.as_str().to_owned()))
            }
            HostCapabilityRoot::Directory { root_dir, writable } => {
                if !writable {
                    return Err(VfsError::ReadOnly);
                }
                Self::resolve_dir_parent_and_leaf(root_dir, path)
            }
        }
    }
}

struct HostFileWriteStream {
    parent_dir: Arc<DirHandle>,
    temp_name: String,
    target_name: String,
    file: Option<File>,
    written_bytes: u64,
    revoked: Arc<AtomicBool>,
    committed: bool,
}

impl Drop for HostFileWriteStream {
    fn drop(&mut self) {
        self.file.take();
        if !self.committed {
            self.parent_dir.unlink_temp_best_effort(&self.temp_name);
        }
    }
}

impl VfsWriteStream for HostFileWriteStream {
    fn write_chunk<'a>(
        &'a mut self,
        offset: u64,
        chunk: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            if self.revoked.load(Ordering::SeqCst) {
                return Err(VfsError::PermissionDenied);
            }
            if offset != self.written_bytes {
                return Err(VfsError::Conflict);
            }
            let next_total = self
                .written_bytes
                .checked_add(chunk.len() as u64)
                .ok_or_else(|| VfsError::InvalidInput("write offset overflow".into()))?;
            let mut file = self
                .file
                .take()
                .ok_or_else(|| VfsError::Backend("write stream already closed".into()))?;
            let owned = chunk.to_vec();
            let res = tokio::task::spawn_blocking(move || {
                let write_res = file.write_all(&owned).map_err(map_io_err);
                (file, write_res)
            })
            .await
            .map_err(|e| VfsError::Backend(format!("host file write task failed: {e}")))?;
            self.file = Some(res.0);
            res.1?;
            self.written_bytes = next_total;
            Ok(())
        })
    }

    fn commit(mut self: Box<Self>) -> ScopedFuture<'static, Result<Option<String>, VfsError>> {
        Box::pin(async move {
            if self.revoked.load(Ordering::SeqCst) {
                self.file.take();
                self.parent_dir.unlink_temp_best_effort(&self.temp_name);
                return Err(VfsError::PermissionDenied);
            }
            let file = self
                .file
                .take()
                .ok_or_else(|| VfsError::Backend("write stream already closed".into()))?;
            let parent_dir = Arc::clone(&self.parent_dir);
            let temp_name = self.temp_name.clone();
            let target_name = self.target_name.clone();
            let revoked = Arc::clone(&self.revoked);
            let commit_res = tokio::task::spawn_blocking(move || {
                file.sync_data().map_err(map_io_err)?;
                drop(file);
                if revoked.load(Ordering::SeqCst) {
                    parent_dir.unlink_temp_best_effort(&temp_name);
                    return Err(VfsError::PermissionDenied);
                }
                parent_dir.commit_temp(&temp_name, &target_name)
            })
            .await
            .map_err(|e| VfsError::Backend(format!("host file commit task failed: {e}")))?;
            match commit_res {
                Ok(()) => {
                    self.committed = true;
                    Ok(None)
                }
                Err(err) => {
                    self.parent_dir.unlink_temp_best_effort(&self.temp_name);
                    Err(err)
                }
            }
        })
    }

    fn abort(mut self: Box<Self>) -> ScopedFuture<'static, Result<(), VfsError>> {
        Box::pin(async move {
            self.file.take();
            let parent_dir = Arc::clone(&self.parent_dir);
            let temp_name = self.temp_name.clone();
            self.committed = true; // Drop won't unlink twice
            let join_res = tokio::task::spawn_blocking(move || {
                parent_dir.unlink_temp_best_effort(&temp_name);
            })
            .await;
            if join_res.is_err() {
                // Best-effort temp cleanup during abort.
            }
            Ok(())
        })
    }
}

impl VfsBackend for HostFileBackend {
    fn stat<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<VfsStat, VfsError>> {
        Box::pin(async move {
            self.ensure_not_revoked()?;
            let root = Arc::clone(&self.root);
            let path_owned = path.clone();
            tokio::task::spawn_blocking(move || match root.as_ref() {
                HostCapabilityRoot::SingleFile {
                    parent_dir,
                    file_name,
                    writable,
                    ..
                } => {
                    if path_owned.is_root() {
                        return Ok(VfsStat {
                            path: VfsPath::root(),
                            kind: VfsNodeKind::Directory,
                            size: 0,
                            readonly: true,
                            version_hex: None,
                            resource_hex: None,
                            entry_hex: None,
                            write_policy: None,
                            creator_user_hex: None,
                        });
                    }
                    {
                        let mut segs = path_owned.segments();
                        if segs.next() != Some(file_name.as_str()) || segs.next().is_some() {
                            return Err(VfsError::NotFound);
                        }
                    }
                    let (kind, size) = parent_dir.stat_entry(file_name.as_str())?;
                    Ok(VfsStat {
                        path: path_owned,
                        kind,
                        size,
                        readonly: !writable,
                        version_hex: None,
                        resource_hex: None,
                        entry_hex: None,
                        write_policy: None,
                        creator_user_hex: None,
                    })
                }
                HostCapabilityRoot::Directory { root_dir, writable } => {
                    if path_owned.is_root() {
                        return Ok(VfsStat {
                            path: VfsPath::root(),
                            kind: VfsNodeKind::Directory,
                            size: 0,
                            readonly: !writable,
                            version_hex: None,
                            resource_hex: None,
                            entry_hex: None,
                            write_policy: None,
                            creator_user_hex: None,
                        });
                    }
                    let (parent, leaf) = Self::resolve_dir_parent_and_leaf(root_dir, &path_owned)?;
                    let (kind, size) = parent.stat_entry(&leaf)?;
                    Ok(VfsStat {
                        path: path_owned,
                        kind,
                        size,
                        readonly: !writable,
                        version_hex: None,
                        resource_hex: None,
                        entry_hex: None,
                        write_policy: None,
                        creator_user_hex: None,
                    })
                }
            })
            .await
            .map_err(|e| VfsError::Backend(format!("host stat task failed: {e}")))?
        })
    }

    fn readdir<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<Vec<VfsDirEntry>, VfsError>> {
        Box::pin(async move {
            self.ensure_not_revoked()?;
            let root = Arc::clone(&self.root);
            let path_owned = path.clone();
            tokio::task::spawn_blocking(move || match root.as_ref() {
                HostCapabilityRoot::SingleFile {
                    parent_dir,
                    file_name,
                    writable,
                    allow_create,
                } => {
                    if !path_owned.is_root() {
                        let mut segs = path_owned.segments();
                        if segs.next() == Some(file_name.as_str()) && segs.next().is_none() {
                            return Err(VfsError::NotADirectory);
                        }
                        return Err(VfsError::NotFound);
                    }
                    // NEVER enumerate parent_dir! Only stat the single granted `file_name`.
                    match parent_dir.stat_entry(file_name.as_str()) {
                        Ok((kind, size)) => Ok(vec![VfsDirEntry {
                            name: file_name.clone(),
                            kind,
                            size,
                            readonly: !writable,
                            version_hex: None,
                            resource_hex: None,
                            entry_hex: None,
                            write_policy: None,
                            creator_user_hex: None,
                        }]),
                        Err(VfsError::NotFound) if *writable && *allow_create => Ok(Vec::new()),
                        Err(err) => Err(err),
                    }
                }
                HostCapabilityRoot::Directory { root_dir, writable } => {
                    let mut cur = root_dir.try_clone()?;
                    for seg in path_owned.segments() {
                        cur = cur.open_subdir(seg)?;
                    }
                    cur.list_children(*writable)
                }
            })
            .await
            .map_err(|e| VfsError::Backend(format!("host readdir task failed: {e}")))?
        })
    }

    fn read<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        Box::pin(async move {
            self.ensure_not_revoked()?;
            let root = Arc::clone(&self.root);
            let path_owned = path.clone();
            tokio::task::spawn_blocking(move || {
                let (parent, leaf) = Self::resolve_target_for_read(&root, &path_owned)?;
                let (file, size) = parent.open_file_ro(&leaf)?;
                if size > MAX_SINGLE_SHOT_READ_BYTES {
                    return Err(VfsError::InvalidInput(format!(
                        "file size ({size} bytes) exceeds single-shot read limit; use streaming read_range"
                    )));
                }
                let cap = usize::try_from(size).unwrap_or(0);
                let mut buf = Vec::with_capacity(cap);
                file.take(size).read_to_end(&mut buf).map_err(map_io_err)?;
                Ok(buf)
            })
            .await
            .map_err(|e| VfsError::Backend(format!("host read task failed: {e}")))?
        })
    }

    fn read_range<'a>(
        &'a self,
        path: &'a VfsPath,
        offset: u64,
        len: u64,
    ) -> ScopedFuture<'a, Result<VfsReadChunk, VfsError>> {
        Box::pin(async move {
            self.ensure_not_revoked()?;
            let root = Arc::clone(&self.root);
            let path_owned = path.clone();
            tokio::task::spawn_blocking(move || {
                let (parent, leaf) = Self::resolve_target_for_read(&root, &path_owned)?;
                let (mut file, total_size) = parent.open_file_ro(&leaf)?;
                let effective_len = if len == 0 {
                    MAX_RANGE_CHUNK_BYTES
                } else {
                    len.min(MAX_RANGE_CHUNK_BYTES)
                };
                let (start, end, eof) = clamp_byte_range(total_size, offset, effective_len);
                let to_read = end - start;
                if to_read == 0 {
                    return VfsReadChunk::new(Vec::new(), total_size, eof);
                }
                file.seek(SeekFrom::Start(start)).map_err(map_io_err)?;
                let cap = usize::try_from(to_read).unwrap_or(0);
                let mut buf = Vec::with_capacity(cap);
                file.take(to_read)
                    .read_to_end(&mut buf)
                    .map_err(map_io_err)?;
                let actual_end = start.saturating_add(buf.len() as u64);
                VfsReadChunk::new(buf, total_size, actual_end >= total_size)
            })
            .await
            .map_err(|e| VfsError::Backend(format!("host read_range task failed: {e}")))?
        })
    }

    fn write<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            self.ensure_not_revoked()?;
            let Some(mut stream) = self.begin_write_stream(path, None).await? else {
                return Err(VfsError::Unsupported);
            };
            if !data.is_empty()
                && let Err(err) = stream.write_chunk(0, data).await
            {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort abort of host file stream after write error"
                )]
                let _ = stream.abort().await;
                return Err(err);
            }
            let _ = stream.commit().await?;
            Ok(())
        })
    }

    fn begin_write_stream<'a>(
        &'a self,
        path: &'a VfsPath,
        expected_version_hex: Option<&'a str>,
    ) -> ScopedFuture<'a, Result<Option<Box<dyn VfsWriteStream>>, VfsError>> {
        Box::pin(async move {
            self.ensure_not_revoked()?;
            if expected_version_hex.is_some() {
                return Err(VfsError::Unsupported);
            }
            let root = Arc::clone(&self.root);
            let revoked = Arc::clone(&self.revoked);
            let path_owned = path.clone();
            let stream = tokio::task::spawn_blocking(move || {
                let (parent_dir, target_name) = Self::resolve_target_for_write(&root, &path_owned)?;
                parent_dir.ensure_target_not_symlink_or_dir(&target_name)?;
                let (file, temp_name) = parent_dir.create_temp_file()?;
                Ok::<HostFileWriteStream, VfsError>(HostFileWriteStream {
                    parent_dir: Arc::new(parent_dir),
                    temp_name,
                    target_name,
                    file: Some(file),
                    written_bytes: 0,
                    revoked,
                    committed: false,
                })
            })
            .await
            .map_err(|e| {
                VfsError::Backend(format!("host begin_write_stream task failed: {e}"))
            })??;
            Ok(Some(Box::new(stream) as Box<dyn VfsWriteStream>))
        })
    }

    fn mkdir<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            self.ensure_not_revoked()?;
            let root = Arc::clone(&self.root);
            let path_owned = path.clone();
            tokio::task::spawn_blocking(move || match root.as_ref() {
                HostCapabilityRoot::SingleFile { .. } => Err(VfsError::PermissionDenied),
                HostCapabilityRoot::Directory { root_dir, writable } => {
                    if !writable {
                        return Err(VfsError::ReadOnly);
                    }
                    let (parent, leaf) = Self::resolve_dir_parent_and_leaf(root_dir, &path_owned)?;
                    parent.mkdir_child(&leaf)
                }
            })
            .await
            .map_err(|e| VfsError::Backend(format!("host mkdir task failed: {e}")))?
        })
    }

    fn remove<'a>(&'a self, path: &'a VfsPath) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            self.ensure_not_revoked()?;
            let root = Arc::clone(&self.root);
            let path_owned = path.clone();
            tokio::task::spawn_blocking(move || match root.as_ref() {
                HostCapabilityRoot::SingleFile { .. } => Err(VfsError::PermissionDenied),
                HostCapabilityRoot::Directory { root_dir, writable } => {
                    if !writable {
                        return Err(VfsError::ReadOnly);
                    }
                    let (parent, leaf) = Self::resolve_dir_parent_and_leaf(root_dir, &path_owned)?;
                    parent.remove_child(&leaf)
                }
            })
            .await
            .map_err(|e| VfsError::Backend(format!("host remove task failed: {e}")))?
        })
    }

    fn rename<'a>(
        &'a self,
        from: &'a VfsPath,
        to: &'a VfsPath,
    ) -> ScopedFuture<'a, Result<(), VfsError>> {
        Box::pin(async move {
            self.ensure_not_revoked()?;
            let root = Arc::clone(&self.root);
            let from_owned = from.clone();
            let to_owned = to.clone();
            tokio::task::spawn_blocking(move || match root.as_ref() {
                HostCapabilityRoot::SingleFile { .. } => Err(VfsError::PermissionDenied),
                HostCapabilityRoot::Directory { root_dir, writable } => {
                    if !writable {
                        return Err(VfsError::ReadOnly);
                    }
                    let (src_parent, src_leaf) =
                        Self::resolve_dir_parent_and_leaf(root_dir, &from_owned)?;
                    let (dst_parent, dst_leaf) =
                        Self::resolve_dir_parent_and_leaf(root_dir, &to_owned)?;
                    src_parent.rename_child_to(&src_leaf, &dst_parent, &dst_leaf)
                }
            })
            .await
            .map_err(|e| VfsError::Backend(format!("host rename task failed: {e}")))?
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let mut rnd = [0u8; 6];
        getrandom::fill(&mut rnd).expect("rnd");
        let dir = std::env::temp_dir().join(format!("ns-host-fs-{tag}-{}", hex::encode(rnd)));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[tokio::test]
    async fn single_file_capability_hides_siblings_blocks_mutations_and_streams_atomically() {
        let dir = temp_test_dir("single");
        let secret_sibling = dir.join("secret.txt");
        let target_file = dir.join("output.bin");
        std::fs::write(&secret_sibling, b"top-secret-sibling").expect("write sibling");

        // Open writable single-file save target that does NOT exist yet!
        let (backend, seg) =
            HostFileBackend::open_single_file(&target_file, true, true).expect("open save target");
        assert_eq!(seg.as_str(), "output.bin");

        // Parent directory enumeration MUST NOT leak `secret.txt`!
        let entries_before = backend.readdir(&VfsPath::root()).await.expect("readdir");
        assert!(
            entries_before.is_empty(),
            "save target before write must not leak siblings: {entries_before:?}"
        );
        assert_eq!(
            backend
                .read(&VfsPath::parse("/secret.txt").unwrap())
                .await
                .err(),
            Some(VfsError::NotFound)
        );
        assert_eq!(
            backend
                .write(&VfsPath::parse("/secret.txt").unwrap(), b"pwned")
                .await
                .err(),
            Some(VfsError::PermissionDenied)
        );
        assert_eq!(
            backend.mkdir(&VfsPath::parse("/sub").unwrap()).await.err(),
            Some(VfsError::PermissionDenied)
        );
        assert_eq!(
            backend
                .remove(&VfsPath::parse("/secret.txt").unwrap())
                .await
                .err(),
            Some(VfsError::PermissionDenied)
        );
        assert_eq!(
            backend
                .rename(
                    &VfsPath::parse("/output.bin").unwrap(),
                    &VfsPath::parse("/secret.txt").unwrap()
                )
                .await
                .err(),
            Some(VfsError::PermissionDenied)
        );

        // Stream multi-chunk write (> 2 MiB) directly to disk & verify atomic commit!
        let out_path = VfsPath::parse("/output.bin").unwrap();
        let mut stream = backend
            .begin_write_stream(&out_path, None)
            .await
            .expect("begin")
            .expect("streaming supported");
        let chunk_a = vec![0xABu8; 1024 * 1024];
        let chunk_b = vec![0xCDu8; 1024 * 1024 + 37];
        stream.write_chunk(0, &chunk_a).await.expect("chunk a");
        // Target must NOT exist before commit!
        assert!(!target_file.exists());
        stream
            .write_chunk(chunk_a.len() as u64, &chunk_b)
            .await
            .expect("chunk b");
        let _ = stream.commit().await.expect("commit");
        assert!(target_file.exists());

        // Bounded range read right across chunk boundary!
        let range = backend
            .read_range(&out_path, (1024 * 1024 - 4) as u64, 8)
            .await
            .expect("read_range");
        assert_eq!(
            range.data(),
            &[0xAB, 0xAB, 0xAB, 0xAB, 0xCD, 0xCD, 0xCD, 0xCD]
        );
        assert_eq!(range.total_size(), (chunk_a.len() + chunk_b.len()) as u64);
        assert!(!range.eof());

        // Sibling remains untouched and invisible in readdir("/")!
        assert_eq!(
            std::fs::read(&secret_sibling).unwrap(),
            b"top-secret-sibling"
        );
        let entries_after = backend
            .readdir(&VfsPath::root())
            .await
            .expect("readdir after");
        assert_eq!(entries_after.len(), 1);
        assert_eq!(entries_after[0].name.as_str(), "output.bin");

        // Abort leaves ZERO temp files behind!
        let mut aborted = backend
            .begin_write_stream(&out_path, None)
            .await
            .expect("begin abort")
            .expect("stream");
        aborted.write_chunk(0, b"partial").await.expect("partial");
        aborted.abort().await.expect("abort");
        let leftover_temps: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with(TEMP_FILE_PREFIX))
            })
            .collect();
        assert!(leftover_temps.is_empty(), "aborted temp file leaked");

        // Revocation IMMEDIATELY blocks in-flight streams and reads!
        let mut revoked_stream = backend
            .begin_write_stream(&out_path, None)
            .await
            .expect("begin rev")
            .expect("stream");
        backend.revoke();
        assert_eq!(
            revoked_stream.write_chunk(0, b"late").await.err(),
            Some(VfsError::PermissionDenied)
        );
        assert_eq!(
            backend.read_range(&out_path, 0, 16).await.err(),
            Some(VfsError::PermissionDenied)
        );
        drop(revoked_stream);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn directory_capability_blocks_symlink_escape_and_toctou() {
        let dir = temp_test_dir("dir-jail");
        let outside = temp_test_dir("outside");
        let outside_secret = outside.join("outside.txt");
        std::fs::write(&outside_secret, b"outside-secret").expect("write outside");

        let sub = dir.join("nested");
        std::fs::create_dir(&sub).expect("mkdir nested");
        std::fs::write(sub.join("ok.txt"), b"inside-ok").expect("write ok");
        std::os::unix::fs::symlink(&outside_secret, dir.join("escape-file")).expect("symlink file");
        std::os::unix::fs::symlink(&outside, dir.join("escape-dir")).expect("symlink dir");

        let backend = HostFileBackend::open_directory(&dir, true).expect("open dir");
        // Symlinks MUST be hidden from readdir and rejected on read/write!
        let listed = backend.readdir(&VfsPath::root()).await.expect("readdir");
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].name.as_str(), "nested");
        assert_eq!(
            backend
                .read_range(&VfsPath::parse("/escape-file").unwrap(), 0, 64)
                .await
                .err(),
            Some(VfsError::PermissionDenied)
        );
        assert_eq!(
            backend
                .read_range(&VfsPath::parse("/escape-dir/outside.txt").unwrap(), 0, 64)
                .await
                .err(),
            Some(VfsError::PermissionDenied)
        );
        assert_eq!(
            backend
                .write(&VfsPath::parse("/escape-file").unwrap(), b"overwrite")
                .await
                .err(),
            Some(VfsError::PermissionDenied)
        );
        // Normal nested read + mkdir + streaming write work cleanly!
        let inside = backend
            .read_range(&VfsPath::parse("/nested/ok.txt").unwrap(), 0, 64)
            .await
            .expect("read ok");
        assert_eq!(inside.data(), b"inside-ok");
        backend
            .mkdir(&VfsPath::parse("/exported").unwrap())
            .await
            .expect("mkdir exported");
        backend
            .write(&VfsPath::parse("/exported/a.txt").unwrap(), b"hello")
            .await
            .expect("write exported");
        assert_eq!(std::fs::read(dir.join("exported/a.txt")).unwrap(), b"hello");

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }
}
