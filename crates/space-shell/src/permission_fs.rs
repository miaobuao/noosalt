use std::io::{Error as IoError, ErrorKind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};

use async_trait::async_trait;
use bashkit::{
    DirEntry, FsBackend, FsLimits, FsUsage, Metadata, Result as BashResult, normalize_path,
    vfs_join,
};
use serde::{Deserialize, Serialize};

use crate::vfs_adapter::is_tmp_path;

/// Every low-level VFS operation exposed by [`bashkit::FsBackend`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum FsOperation {
    Read,
    Write,
    Append,
    Mkdir,
    Remove,
    Stat,
    ReadDir,
    Exists,
    Rename,
    Copy,
    Symlink,
    ReadLink,
    Chmod,
    SetModifiedTime,
}

impl FsOperation {
    /// Returns `true` for operations that mutate filesystem state or metadata.
    pub const fn is_mutation(self) -> bool {
        matches!(
            self,
            Self::Write
                | Self::Append
                | Self::Mkdir
                | Self::Remove
                | Self::Rename
                | Self::Copy
                | Self::Symlink
                | Self::Chmod
                | Self::SetModifiedTime
        )
    }
}

/// Per-execution filesystem permission policy applied by [`PermissionFsBackend`].
///
/// The 3-variant enum eliminates the contradictory `(allow_writes: true, allow_tmp_writes: false)`
/// state that a pair of booleans could represent.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub enum ShellFsPolicy {
    /// Full read-write access (subject to underlying VFS mount & write policies).
    #[default]
    ReadWrite,
    /// Strict fail-closed read-only policy: denies all writes including `/tmp`.
    ReadOnly,
    /// Denies persistent workspace writes while allowing ephemeral writes under `/tmp`.
    ReadOnlyWithTmp,
}

impl ShellFsPolicy {
    const TAG_READ_ONLY: u8 = 0;
    const TAG_READ_WRITE: u8 = 1;
    const TAG_READ_ONLY_WITH_TMP: u8 = 2;

    /// Full read-write access (subject to underlying VFS mount & write policies).
    pub const fn read_write() -> Self {
        Self::ReadWrite
    }

    /// Strict fail-closed read-only policy: denies all writes including `/tmp`.
    pub const fn read_only() -> Self {
        Self::ReadOnly
    }

    /// Denies persistent workspace writes while allowing ephemeral writes under `/tmp`.
    pub const fn read_only_with_tmp() -> Self {
        Self::ReadOnlyWithTmp
    }

    /// Returns `true` if a mutation targeting `path` is permitted by this policy.
    pub fn is_write_allowed(&self, path: &Path) -> bool {
        match self {
            Self::ReadWrite => true,
            Self::ReadOnly => false,
            Self::ReadOnlyWithTmp => is_tmp_path(&normalize_path(path)),
        }
    }

    const fn to_tag(self) -> u8 {
        match self {
            Self::ReadOnly => Self::TAG_READ_ONLY,
            Self::ReadWrite => Self::TAG_READ_WRITE,
            Self::ReadOnlyWithTmp => Self::TAG_READ_ONLY_WITH_TMP,
        }
    }

    const fn from_tag(tag: u8) -> Self {
        match tag {
            Self::TAG_READ_WRITE => Self::ReadWrite,
            Self::TAG_READ_ONLY_WITH_TMP => Self::ReadOnlyWithTmp,
            // Fail closed on any unexpected tag value.
            _ => Self::ReadOnly,
        }
    }
}

/// Shared atomic handle allowing per-command policy switching on a persistent `ShellSession`.
#[derive(Clone, Debug)]
pub struct ShellFsPolicyHandle {
    tag: Arc<AtomicU8>,
}

impl ShellFsPolicyHandle {
    pub fn new(policy: ShellFsPolicy) -> Self {
        Self {
            tag: Arc::new(AtomicU8::new(policy.to_tag())),
        }
    }

    pub fn read_write() -> Self {
        Self::new(ShellFsPolicy::ReadWrite)
    }

    pub fn get(&self) -> ShellFsPolicy {
        ShellFsPolicy::from_tag(self.tag.load(Ordering::SeqCst))
    }

    pub fn set(&self, policy: ShellFsPolicy) {
        self.tag.store(policy.to_tag(), Ordering::SeqCst);
    }

    pub fn is_write_allowed(&self, path: &Path) -> bool {
        self.get().is_write_allowed(path)
    }

    /// Temporarily overrides the policy until the returned guard is dropped.
    pub fn scoped_override(&self, policy: ShellFsPolicy) -> PolicyRestoreGuard {
        let previous = ShellFsPolicy::from_tag(self.tag.swap(policy.to_tag(), Ordering::SeqCst));
        PolicyRestoreGuard {
            tag: Arc::clone(&self.tag),
            previous,
        }
    }
}

/// Restores the prior [`ShellFsPolicy`] when dropped (including on cancellation or panic).
pub struct PolicyRestoreGuard {
    tag: Arc<AtomicU8>,
    previous: ShellFsPolicy,
}

impl Drop for PolicyRestoreGuard {
    fn drop(&mut self) {
        self.tag.store(self.previous.to_tag(), Ordering::SeqCst);
    }
}

/// Optional synchronous interception hook evaluated on every normalized VFS primitive.
pub trait FsPermissionHook: Send + Sync {
    fn check(&self, op: FsOperation, normalized_path: &Path) -> std::result::Result<(), String>;
}

/// Decorator over any [`FsBackend`] enforcing [`ShellFsPolicy`] and optional [`FsPermissionHook`]
/// at every filesystem primitive without altering `space-vfs`.
pub struct PermissionFsBackend<B: FsBackend> {
    inner: B,
    policy: ShellFsPolicyHandle,
    hook: Option<Arc<dyn FsPermissionHook>>,
}

impl<B: FsBackend> PermissionFsBackend<B> {
    pub fn new(inner: B, policy: ShellFsPolicyHandle) -> Self {
        Self {
            inner,
            policy,
            hook: None,
        }
    }

    pub fn with_hook(
        inner: B,
        policy: ShellFsPolicyHandle,
        hook: Arc<dyn FsPermissionHook>,
    ) -> Self {
        Self {
            inner,
            policy,
            hook: Some(hook),
        }
    }

    pub fn inner(&self) -> &B {
        &self.inner
    }

    pub fn policy(&self) -> &ShellFsPolicyHandle {
        &self.policy
    }

    fn authorize(&self, op: FsOperation, path: &Path) -> BashResult<()> {
        let norm = normalize_path(path);
        if op.is_mutation() && !self.policy.is_write_allowed(&norm) {
            return Err(IoError::new(
                ErrorKind::PermissionDenied,
                format!("read-only shell policy: cannot modify {}", norm.display()),
            )
            .into());
        }
        if let Some(hook) = &self.hook
            && let Err(reason) = hook.check(op, &norm)
        {
            return Err(IoError::new(ErrorKind::PermissionDenied, reason).into());
        }
        Ok(())
    }
}

#[async_trait]
impl<B: FsBackend> FsBackend for PermissionFsBackend<B> {
    async fn read(&self, path: &Path) -> BashResult<Vec<u8>> {
        self.authorize(FsOperation::Read, path)?;
        self.inner.read(path).await
    }

    async fn write(&self, path: &Path, content: &[u8]) -> BashResult<()> {
        self.authorize(FsOperation::Write, path)?;
        self.inner.write(path, content).await
    }

    async fn append(&self, path: &Path, content: &[u8]) -> BashResult<()> {
        self.authorize(FsOperation::Append, path)?;
        self.inner.append(path, content).await
    }

    async fn mkdir(&self, path: &Path, recursive: bool) -> BashResult<()> {
        self.authorize(FsOperation::Mkdir, path)?;
        self.inner.mkdir(path, recursive).await
    }

    async fn remove(&self, path: &Path, recursive: bool) -> BashResult<()> {
        self.authorize(FsOperation::Remove, path)?;
        if recursive && self.hook.is_some() {
            let mut stack = vec![path.to_path_buf()];
            while let Some(cur) = stack.pop() {
                if let Ok(entries) = self.inner.read_dir(&cur).await {
                    for entry in entries {
                        let child = cur.join(&entry.name);
                        self.authorize(FsOperation::Remove, &child)?;
                        if entry.metadata.file_type.is_dir() {
                            stack.push(child);
                        }
                    }
                }
            }
        }
        self.inner.remove(path, recursive).await
    }

    async fn stat(&self, path: &Path) -> BashResult<Metadata> {
        self.authorize(FsOperation::Stat, path)?;
        let mut meta = self.inner.stat(path).await?;
        if !self.policy.is_write_allowed(path) {
            meta.mode &= !0o222;
        }
        Ok(meta)
    }

    async fn read_dir(&self, path: &Path) -> BashResult<Vec<DirEntry>> {
        self.authorize(FsOperation::ReadDir, path)?;
        let norm = normalize_path(path);
        let mut entries = self.inner.read_dir(path).await?;
        for entry in &mut entries {
            let child = vfs_join(&norm, &entry.name);
            if !self.policy.is_write_allowed(&child) {
                entry.metadata.mode &= !0o222;
            }
        }
        Ok(entries)
    }

    async fn exists(&self, path: &Path) -> BashResult<bool> {
        self.authorize(FsOperation::Exists, path)?;
        self.inner.exists(path).await
    }

    async fn rename(&self, from: &Path, to: &Path) -> BashResult<()> {
        // Both endpoints are mutated on rename (and this blocks moving read-only files into /tmp).
        self.authorize(FsOperation::Rename, from)?;
        self.authorize(FsOperation::Rename, to)?;
        self.inner.rename(from, to).await
    }

    async fn copy(&self, from: &Path, to: &Path) -> BashResult<()> {
        self.authorize(FsOperation::Read, from)?;
        self.authorize(FsOperation::Copy, to)?;
        self.inner.copy(from, to).await
    }

    async fn symlink(&self, target: &Path, link: &Path) -> BashResult<()> {
        self.authorize(FsOperation::Symlink, link)?;
        self.inner.symlink(target, link).await
    }

    async fn read_link(&self, path: &Path) -> BashResult<PathBuf> {
        self.authorize(FsOperation::ReadLink, path)?;
        self.inner.read_link(path).await
    }

    async fn chmod(&self, path: &Path, mode: u32) -> BashResult<()> {
        self.authorize(FsOperation::Chmod, path)?;
        self.inner.chmod(path, mode).await
    }

    #[cfg(not(target_arch = "wasm32"))]
    async fn set_modified_time(&self, path: &Path, time: std::time::SystemTime) -> BashResult<()> {
        self.authorize(FsOperation::SetModifiedTime, path)?;
        self.inner.set_modified_time(path, time).await
    }

    #[cfg(target_arch = "wasm32")]
    async fn set_modified_time(&self, path: &Path, time: web_time::SystemTime) -> BashResult<()> {
        self.authorize(FsOperation::SetModifiedTime, path)?;
        self.inner.set_modified_time(path, time).await
    }

    fn usage(&self) -> FsUsage {
        self.inner.usage()
    }

    fn limits(&self) -> FsLimits {
        self.inner.limits()
    }
}
