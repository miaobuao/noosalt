use std::io::{Error as IoError, ErrorKind};
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use bashkit::{
    DirEntry, FileSystem, FileType, FsBackend, FsLimits, InMemoryFs, Metadata,
    Result as BashResult, normalize_path,
};
use space_vfs::{Namespace, VfsError, VfsNodeKind, VfsPath};

const MAX_TMP_BYTES: u64 = 16 * 1024 * 1024;
const MAX_TMP_FILE_BYTES: u64 = 4 * 1024 * 1024;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn drive<F: std::future::Future>(fut: F) -> F::Output {
    fut.await
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn drive<'a, F: std::future::Future + 'a>(
    fut: F,
) -> impl std::future::Future<Output = F::Output> + Send + 'a {
    send_wrapper::SendWrapper::new(Box::pin(fut))
}

pub(crate) fn is_tmp_path_bytes(norm: &[u8]) -> bool {
    if norm.len() == 4 {
        norm[0] == b'/' && norm[1] == b't' && norm[2] == b'm' && norm[3] == b'p'
    } else if norm.len() >= 5 {
        norm[0] == b'/' && norm[1] == b't' && norm[2] == b'm' && norm[3] == b'p' && norm[4] == b'/'
    } else {
        false
    }
}

pub(crate) fn is_tmp_path(norm: &Path) -> bool {
    is_tmp_path_bytes(norm.as_os_str().as_encoded_bytes())
}

fn to_vfs_path(path: &Path) -> BashResult<VfsPath> {
    let raw = path
        .to_str()
        .ok_or_else(|| IoError::new(ErrorKind::InvalidInput, "non-utf8 virtual path"))?;
    VfsPath::parse(raw).map_err(map_vfs_err)
}

fn map_vfs_err(err: VfsError) -> bashkit::Error {
    match err {
        VfsError::NotFound => IoError::from(ErrorKind::NotFound).into(),
        VfsError::ReadOnly => IoError::new(ErrorKind::ReadOnlyFilesystem, err.to_string()).into(),
        VfsError::PermissionDenied | VfsError::SessionInvalidated => {
            IoError::new(ErrorKind::PermissionDenied, err.to_string()).into()
        }
        VfsError::AlreadyExists => IoError::from(ErrorKind::AlreadyExists).into(),
        VfsError::NotADirectory => IoError::other("not a directory").into(),
        VfsError::IsADirectory => IoError::other("is a directory").into(),
        VfsError::InvalidPath | VfsError::InvalidInput(_) => {
            IoError::new(ErrorKind::InvalidInput, err.to_string()).into()
        }
        VfsError::Conflict => IoError::other("version conflict").into(),
        VfsError::Cancelled => IoError::new(ErrorKind::Interrupted, err.to_string()).into(),
        VfsError::Unsupported | VfsError::VersionTooNew { .. } => {
            IoError::new(ErrorKind::Unsupported, err.to_string()).into()
        }
        VfsError::MissingObject | VfsError::Backend(_) => IoError::other(err.to_string()).into(),
    }
}

fn meta_from_stat(kind: VfsNodeKind, size: u64, readonly: bool) -> Metadata {
    let file_type = match kind {
        VfsNodeKind::Directory => FileType::Directory,
        VfsNodeKind::File | VfsNodeKind::AppendLog => FileType::File,
    };
    let mode = match (kind, readonly) {
        (VfsNodeKind::Directory, true) => 0o555,
        (VfsNodeKind::Directory, false) => 0o755,
        (_, true) => 0o444,
        (_, false) => 0o644,
    };
    Metadata {
        file_type,
        size,
        mode,
        ..Metadata::default()
    }
}

/// Bridges a capability-scoped `space_vfs::Namespace` plus a bounded session-private
/// `/tmp` directory into `bashkit::FsBackend`.
pub struct SpaceNamespaceBackend {
    ns: Arc<Namespace>,
    tmp: InMemoryFs,
}

impl SpaceNamespaceBackend {
    pub fn new(ns: Arc<Namespace>) -> Self {
        let mut limits = FsLimits::new();
        limits.max_total_bytes = MAX_TMP_BYTES;
        limits.max_file_size = MAX_TMP_FILE_BYTES;
        limits.max_file_count = 256;
        limits.max_dir_count = 64;
        let tmp = InMemoryFs::with_limits(limits);
        tmp.add_dir("/tmp", 0o755);
        Self { ns, tmp }
    }

    fn check_valid(&self) -> BashResult<()> {
        if self.ns.is_invalidated() {
            return Err(
                IoError::new(ErrorKind::PermissionDenied, "vfs session invalidated").into(),
            );
        }
        Ok(())
    }

    async fn read_vfs(&self, path: &VfsPath) -> BashResult<Vec<u8>> {
        let ns = Arc::clone(&self.ns);
        let p = path.clone();
        drive(async move { ns.read(&p).await })
            .await
            .map_err(map_vfs_err)
    }

    async fn write_vfs(&self, path: &VfsPath, data: &[u8]) -> BashResult<()> {
        let ns = Arc::clone(&self.ns);
        let p = path.clone();
        let owned = data.to_vec();
        drive(async move { ns.write(&p, &owned).await })
            .await
            .map_err(map_vfs_err)
    }

    async fn stat_vfs(&self, path: &VfsPath) -> BashResult<space_vfs::VfsStat> {
        let ns = Arc::clone(&self.ns);
        let p = path.clone();
        drive(async move { ns.stat(&p).await })
            .await
            .map_err(map_vfs_err)
    }

    async fn mkdir_vfs(&self, path: &VfsPath) -> BashResult<()> {
        let ns = Arc::clone(&self.ns);
        let p = path.clone();
        drive(async move { ns.mkdir(&p).await })
            .await
            .map_err(map_vfs_err)
    }

    async fn remove_vfs(&self, path: &VfsPath) -> BashResult<()> {
        let ns = Arc::clone(&self.ns);
        let p = path.clone();
        drive(async move { ns.remove(&p).await })
            .await
            .map_err(map_vfs_err)
    }

    async fn remove_vfs_recursive(&self, root: &VfsPath) -> BashResult<()> {
        let mut stack = vec![(root.clone(), false)];
        while let Some((cur, expanded)) = stack.pop() {
            if expanded {
                self.remove_vfs(&cur).await?;
                continue;
            }
            let st = self.stat_vfs(&cur).await?;
            if st.kind == VfsNodeKind::Directory {
                let ns = Arc::clone(&self.ns);
                let p = cur.clone();
                let entries = drive(async move { ns.readdir(&p).await })
                    .await
                    .map_err(map_vfs_err)?;
                stack.push((cur.clone(), true));
                for entry in entries {
                    let child = cur.join_validated_segment(&entry.name);
                    stack.push((child, false));
                }
            } else {
                self.remove_vfs(&cur).await?;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl FsBackend for SpaceNamespaceBackend {
    async fn read(&self, path: &Path) -> BashResult<Vec<u8>> {
        self.check_valid()?;
        let norm = normalize_path(path);
        if is_tmp_path(&norm) {
            return self.tmp.read_file(&norm).await;
        }
        let vp = to_vfs_path(&norm)?;
        self.read_vfs(&vp).await
    }

    async fn write(&self, path: &Path, content: &[u8]) -> BashResult<()> {
        self.check_valid()?;
        let norm = normalize_path(path);
        if is_tmp_path(&norm) {
            return self.tmp.write_file(&norm, content).await;
        }
        let vp = to_vfs_path(&norm)?;
        self.write_vfs(&vp, content).await
    }

    async fn append(&self, path: &Path, content: &[u8]) -> BashResult<()> {
        self.check_valid()?;
        let norm = normalize_path(path);
        if is_tmp_path(&norm) {
            return self.tmp.append_file(&norm, content).await;
        }
        let vp = to_vfs_path(&norm)?;
        let mut combined = match self.read_vfs(&vp).await {
            Ok(existing) => existing,
            Err(err) => match &err {
                bashkit::Error::Io(io_err) if io_err.kind() == ErrorKind::NotFound => Vec::new(),
                _ => return Err(err),
            },
        };
        combined.extend_from_slice(content);
        self.write_vfs(&vp, &combined).await
    }

    async fn mkdir(&self, path: &Path, recursive: bool) -> BashResult<()> {
        self.check_valid()?;
        let norm = normalize_path(path);
        if is_tmp_path(&norm) {
            return self.tmp.mkdir(&norm, recursive).await;
        }
        let vp = to_vfs_path(&norm)?;
        if !recursive {
            return self.mkdir_vfs(&vp).await;
        }
        let mut cur = VfsPath::root();
        for seg in vp.segments() {
            cur = cur.join_segment(seg).map_err(map_vfs_err)?;
            match self.stat_vfs(&cur).await {
                Ok(st) if st.kind == VfsNodeKind::Directory => continue,
                Ok(_) => return Err(IoError::from(ErrorKind::AlreadyExists).into()),
                Err(bashkit::Error::Io(io_err)) if io_err.kind() == ErrorKind::NotFound => {
                    self.mkdir_vfs(&cur).await?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    async fn remove(&self, path: &Path, recursive: bool) -> BashResult<()> {
        self.check_valid()?;
        let norm = normalize_path(path);
        if norm == Path::new("/tmp") {
            return Err(IoError::new(ErrorKind::PermissionDenied, "cannot remove /tmp").into());
        }
        if is_tmp_path(&norm) {
            return self.tmp.remove(&norm, recursive).await;
        }
        let vp = to_vfs_path(&norm)?;
        if recursive {
            self.remove_vfs_recursive(&vp).await
        } else {
            self.remove_vfs(&vp).await
        }
    }

    async fn stat(&self, path: &Path) -> BashResult<Metadata> {
        self.check_valid()?;
        let norm = normalize_path(path);
        if is_tmp_path(&norm) {
            return self.tmp.stat(&norm).await;
        }
        let vp = to_vfs_path(&norm)?;
        if vp.is_root() {
            return Ok(meta_from_stat(VfsNodeKind::Directory, 0, true));
        }
        let st = self.stat_vfs(&vp).await?;
        Ok(meta_from_stat(st.kind, st.size, st.readonly))
    }

    async fn read_dir(&self, path: &Path) -> BashResult<Vec<DirEntry>> {
        self.check_valid()?;
        let norm = normalize_path(path);
        if is_tmp_path(&norm) {
            return self.tmp.read_dir(&norm).await;
        }
        let vp = to_vfs_path(&norm)?;
        let ns = Arc::clone(&self.ns);
        let vp_owned = vp.clone();
        let listed = drive(async move { ns.readdir(&vp_owned).await }).await;
        let entries = match listed {
            Ok(v) => v,
            Err(VfsError::NotFound) if vp.is_root() => Vec::new(),
            Err(e) => return Err(map_vfs_err(e)),
        };
        let mut out: Vec<DirEntry> = entries
            .into_iter()
            .map(|e| DirEntry {
                name: e.name.into_string(),
                metadata: meta_from_stat(e.kind, e.size, e.readonly),
            })
            .collect();
        if vp.is_root() && !out.iter().any(|e| e.name == "tmp") {
            out.push(DirEntry {
                name: "tmp".to_owned(),
                metadata: meta_from_stat(VfsNodeKind::Directory, 0, false),
            });
            out.sort_by(|a, b| a.name.cmp(&b.name));
        }
        Ok(out)
    }

    async fn exists(&self, path: &Path) -> BashResult<bool> {
        match self.stat(path).await {
            Ok(_) => Ok(true),
            Err(bashkit::Error::Io(io_err)) if io_err.kind() == ErrorKind::NotFound => Ok(false),
            Err(e) => Err(e),
        }
    }

    async fn rename(&self, from: &Path, to: &Path) -> BashResult<()> {
        self.check_valid()?;
        let from_norm = normalize_path(from);
        let to_norm = normalize_path(to);
        if is_tmp_path(&from_norm) && is_tmp_path(&to_norm) {
            return self.tmp.rename(&from_norm, &to_norm).await;
        }
        if is_tmp_path(&from_norm) || is_tmp_path(&to_norm) {
            let data = self.read(&from_norm).await?;
            self.write(&to_norm, &data).await?;
            return self.remove(&from_norm, false).await;
        }
        let from_vp = to_vfs_path(&from_norm)?;
        let to_vp = to_vfs_path(&to_norm)?;
        let ns = Arc::clone(&self.ns);
        drive(async move { ns.rename(&from_vp, &to_vp).await })
            .await
            .map_err(map_vfs_err)
    }

    async fn copy(&self, from: &Path, to: &Path) -> BashResult<()> {
        self.check_valid()?;
        let bytes = self.read(from).await?;
        self.write(to, &bytes).await
    }

    async fn symlink(&self, _target: &Path, _link: &Path) -> BashResult<()> {
        self.check_valid()?;
        Err(IoError::new(
            ErrorKind::Unsupported,
            "symlinks unsupported in 9P namespace",
        )
        .into())
    }

    async fn read_link(&self, _path: &Path) -> BashResult<std::path::PathBuf> {
        self.check_valid()?;
        Err(IoError::new(
            ErrorKind::Unsupported,
            "symlinks unsupported in 9P namespace",
        )
        .into())
    }

    async fn chmod(&self, path: &Path, _mode: u32) -> BashResult<()> {
        let meta = self.stat(path).await?;
        if meta.mode & 0o200 == 0 {
            return Err(IoError::new(ErrorKind::ReadOnlyFilesystem, "read-only filesystem").into());
        }
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn set_modified_time(&self, path: &Path, time: std::time::SystemTime) -> BashResult<()> {
        self.check_valid()?;
        let norm = normalize_path(path);
        if is_tmp_path(&norm) {
            return self.tmp.set_modified_time(&norm, time).await;
        }
        let meta = self.stat(&norm).await?;
        if meta.mode & 0o200 == 0 {
            return Err(IoError::new(ErrorKind::ReadOnlyFilesystem, "read-only filesystem").into());
        }
        Ok(())
    }

    #[cfg(target_arch = "wasm32")]
    async fn set_modified_time(&self, path: &Path, time: web_time::SystemTime) -> BashResult<()> {
        self.check_valid()?;
        let norm = normalize_path(path);
        if is_tmp_path(&norm) {
            return self.tmp.set_modified_time(&norm, time).await;
        }
        let meta = self.stat(&norm).await?;
        if meta.mode & 0o200 == 0 {
            return Err(IoError::new(ErrorKind::ReadOnlyFilesystem, "read-only filesystem").into());
        }
        Ok(())
    }
}
