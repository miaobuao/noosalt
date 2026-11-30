use std::collections::BTreeMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use bashkit::{
    Builtin, BuiltinContext, ExecResult, FileSystem, Result as BashResult, normalize_path,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use space_vfs::{Namespace, VfsError, VfsNodeKind, VfsPath, VfsWritePolicy};

use crate::permission_fs::{FsOperation, FsPermissionHook, ShellFsPolicyHandle};

/// Witness type restricting `spaceApp.schemaVersion` strictly to `1` during `app-copy`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct PackageSchemaVersionV1;

impl Serialize for PackageSchemaVersionV1 {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u64(1)
    }
}

impl<'de> Deserialize<'de> for PackageSchemaVersionV1 {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = u64::deserialize(deserializer)?;
        if raw != 1 {
            return Err(serde::de::Error::custom("spaceApp.schemaVersion must be 1"));
        }
        Ok(Self)
    }
}

#[derive(Serialize, Deserialize)]
struct AppCopySpaceAppMeta {
    #[serde(rename = "schemaVersion")]
    schema_version: PackageSchemaVersionV1,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

#[derive(Serialize, Deserialize)]
struct AppCopyPackageManifest {
    #[serde(default)]
    name: Option<String>,
    #[serde(rename = "spaceApp")]
    space_app: AppCopySpaceAppMeta,
    #[serde(flatten)]
    extra: BTreeMap<String, serde_json::Value>,
}

const MAX_PACKAGE_ID_LEN: usize = 128;

/// Validated reverse-DNS app package ID (guarantees `is_valid_package_id` by construction).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct UserAppPackageId(String);

impl UserAppPackageId {
    pub fn parse(raw: &str) -> Result<Self, String> {
        if !is_valid_package_id(raw) {
            return Err(format!(
                "invalid reverse-DNS package id '{raw}' (expected at least 2 dot-separated segments, e.g. u.alice.my-app)"
            ));
        }
        Ok(Self(raw.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

pub fn is_valid_package_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_PACKAGE_ID_LEN {
        return false;
    }
    let segments: Vec<&str> = id.split('.').collect();
    if segments.len() < 2 {
        return false;
    }
    for (idx, seg) in segments.iter().enumerate() {
        if seg.is_empty() || seg.starts_with('-') || seg.ends_with('-') {
            return false;
        }
        let mut chars = seg.bytes();
        let Some(first) = chars.next() else {
            return false;
        };
        let valid_first = if idx == 0 {
            first.is_ascii_lowercase()
        } else {
            first.is_ascii_lowercase() || first.is_ascii_digit()
        };
        if !valid_first {
            return false;
        }
        if !chars.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return false;
        }
    }
    true
}

fn resolve_path(cwd: &Path, raw: &str) -> Option<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    let joined = if raw.starts_with('/') {
        PathBuf::from(raw)
    } else {
        cwd.join(raw)
    };
    Some(normalize_path(&joined))
}

type CopyFuture<'a> = Pin<Box<dyn Future<Output = BashResult<()>> + Send + 'a>>;

fn copy_dir_recursive<'a>(
    fs: &'a dyn FileSystem,
    src: &'a Path,
    dst: &'a Path,
    mkdir_root: bool,
) -> CopyFuture<'a> {
    Box::pin(async move {
        let meta = fs.stat(src).await?;
        if meta.file_type.is_dir() {
            if dst == src || dst.starts_with(src) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "cannot copy a directory into itself or its descendant",
                )
                .into());
            }
            if mkdir_root {
                fs.mkdir(dst, true).await?;
            }
            let entries = fs.read_dir(src).await?;
            for entry in entries {
                let s_child = src.join(&entry.name);
                let d_child = dst.join(&entry.name);
                if entry.metadata.file_type.is_dir() {
                    copy_dir_recursive(fs, &s_child, &d_child, true).await?;
                } else {
                    let bytes = fs.read_file(&s_child).await?;
                    fs.write_file(&d_child, &bytes).await?;
                }
            }
            Ok(())
        } else {
            let bytes = fs.read_file(src).await?;
            fs.write_file(dst, &bytes).await
        }
    })
}

fn vfs_to_bash_err(err: VfsError) -> bashkit::Error {
    let kind = match err {
        VfsError::NotFound => std::io::ErrorKind::NotFound,
        VfsError::PermissionDenied | VfsError::ReadOnly => std::io::ErrorKind::PermissionDenied,
        VfsError::AlreadyExists => std::io::ErrorKind::AlreadyExists,
        VfsError::NotADirectory => std::io::ErrorKind::NotADirectory,
        VfsError::IsADirectory => std::io::ErrorKind::IsADirectory,
        VfsError::InvalidPath | VfsError::InvalidInput(_) => std::io::ErrorKind::InvalidInput,
        _ => std::io::ErrorKind::Other,
    };
    std::io::Error::new(kind, err.to_string()).into()
}

/// Resolves the `ManagersOnly` ancestor root when `dst` targets a space apps directory
/// (either an existing ancestor carrying `VfsWritePolicy::ManagersOnly`, a mount point
/// ending in `/apps`, or an `apps` parent directory such as `/space/apps` / `/spaces/<hex>/apps`).
async fn resolve_managers_only_apps_root(
    ns: &Arc<Namespace>,
    dst: &Path,
) -> Option<(VfsPath, VfsPath)> {
    let raw = dst.to_str()?;
    let dst_vfs = VfsPath::parse(raw).ok()?;
    let parent = dst_vfs.parent()?;

    // 1. Check nearest existing ancestor for `ManagersOnly` write policy.
    let mut probe = Some(parent.clone());
    while let Some(cur) = probe {
        let ns_clone = Arc::clone(ns);
        let cur_clone = cur.clone();
        if let Ok(st) =
            crate::vfs_adapter::drive(async move { ns_clone.stat(&cur_clone).await }).await
        {
            if st.write_policy == Some(VfsWritePolicy::ManagersOnly) {
                return Some((cur, dst_vfs));
            }
            break;
        }
        probe = cur.parent();
    }

    // 2. Check if destination resides inside an `apps` directory or `/apps` mount.
    let mut cursor = Some(parent);
    while let Some(cur) = cursor {
        if cur.file_name() == Some("apps") {
            return Some((cur, dst_vfs));
        }
        cursor = cur.parent();
    }
    None
}

async fn ns_write_managers_only(
    ns: &Arc<Namespace>,
    path: &VfsPath,
    bytes: Vec<u8>,
) -> BashResult<()> {
    let ns = Arc::clone(ns);
    let path = path.clone();
    crate::vfs_adapter::drive(async move {
        ns.write_with_policy(&path, &bytes, VfsWritePolicy::ManagersOnly)
            .await
    })
    .await
    .map(|_| ())
    .map_err(vfs_to_bash_err)
}

async fn ensure_managers_only_dir(ns: &Arc<Namespace>, dir: &VfsPath) -> BashResult<()> {
    let ns_clone = Arc::clone(ns);
    let dir_clone = dir.clone();
    let stat_res = crate::vfs_adapter::drive(async move { ns_clone.stat(&dir_clone).await }).await;
    match stat_res {
        Ok(st) => {
            if st.kind != VfsNodeKind::Directory {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::NotADirectory,
                    format!("{} is not a directory", dir.as_str()),
                )
                .into());
            }
            if st.write_policy != Some(VfsWritePolicy::ManagersOnly) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    format!("{} must have managers_only write policy", dir.as_str()),
                )
                .into());
            }
            Ok(())
        }
        Err(VfsError::NotFound) => {
            let ns_clone = Arc::clone(ns);
            let dir_clone = dir.clone();
            crate::vfs_adapter::drive(async move {
                ns_clone
                    .mkdir_with_policy(&dir_clone, VfsWritePolicy::ManagersOnly)
                    .await
            })
            .await
            .map_err(vfs_to_bash_err)
        }
        Err(e) => Err(vfs_to_bash_err(e)),
    }
}

async fn ensure_managers_only_ancestors(
    ns: &Arc<Namespace>,
    apps_root: &VfsPath,
    dst_vfs: &VfsPath,
) -> BashResult<()> {
    ensure_managers_only_dir(ns, apps_root).await?;
    if let Some(parent) = dst_vfs.parent()
        && let Some(rel) = parent.strip_prefix(apps_root)
    {
        let mut cursor = apps_root.clone();
        for seg in rel.segments() {
            cursor = cursor.join_segment(seg).map_err(vfs_to_bash_err)?;
            ensure_managers_only_dir(ns, &cursor).await?;
        }
    }
    Ok(())
}

struct ManagersOnlyCopyCtx<'a> {
    fs: &'a dyn FileSystem,
    ns: &'a Arc<Namespace>,
    hook: Option<&'a Arc<dyn FsPermissionHook>>,
    apps_root: &'a VfsPath,
}

fn copy_dir_recursive_managers_only<'a>(
    c: &'a ManagersOnlyCopyCtx<'a>,
    src: &'a Path,
    dst: &'a Path,
    dst_vfs: &'a VfsPath,
    mkdir_root: bool,
) -> CopyFuture<'a> {
    Box::pin(async move {
        if let Some(h) = c.hook {
            h.check(FsOperation::Read, src)
                .map_err(|r| std::io::Error::new(std::io::ErrorKind::PermissionDenied, r))?;
            h.check(FsOperation::Write, dst)
                .map_err(|r| std::io::Error::new(std::io::ErrorKind::PermissionDenied, r))?;
        }
        let meta = c.fs.stat(src).await?;
        if meta.file_type.is_dir() {
            if dst == src || dst.starts_with(src) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "cannot copy a directory into itself or its descendant",
                )
                .into());
            }
            ensure_managers_only_ancestors(c.ns, c.apps_root, dst_vfs).await?;
            if mkdir_root {
                ensure_managers_only_dir(c.ns, dst_vfs).await?;
            }
            let entries = c.fs.read_dir(src).await?;
            for entry in entries {
                let s_child = src.join(&entry.name);
                let d_child = dst.join(&entry.name);
                let d_child_vfs = dst_vfs.join_segment(&entry.name).map_err(vfs_to_bash_err)?;
                if entry.metadata.file_type.is_dir() {
                    copy_dir_recursive_managers_only(c, &s_child, &d_child, &d_child_vfs, true)
                        .await?;
                } else {
                    if let Some(h) = c.hook {
                        h.check(FsOperation::Read, &s_child).map_err(|r| {
                            std::io::Error::new(std::io::ErrorKind::PermissionDenied, r)
                        })?;
                        h.check(FsOperation::Write, &d_child).map_err(|r| {
                            std::io::Error::new(std::io::ErrorKind::PermissionDenied, r)
                        })?;
                    }
                    let bytes = c.fs.read_file(&s_child).await?;
                    ns_write_managers_only(c.ns, &d_child_vfs, bytes).await?;
                }
            }
            Ok(())
        } else {
            ensure_managers_only_ancestors(c.ns, c.apps_root, dst_vfs).await?;
            let bytes = c.fs.read_file(src).await?;
            ns_write_managers_only(c.ns, dst_vfs, bytes).await?;
            Ok(())
        }
    })
}

/// Builtin command `app-copy` clones a malleable app package directory while
/// enforcing reverse-DNS package naming,
/// validating the source `package.json` (`spaceApp.schemaVersion == 1`) before writing,
/// and enforcing `ManagersOnly` write policy under `/space/apps`.
pub struct AppCopyBuiltin {
    ns: Arc<Namespace>,
    policy: ShellFsPolicyHandle,
    hook: Option<Arc<dyn FsPermissionHook>>,
}

impl AppCopyBuiltin {
    pub fn new(ns: Arc<Namespace>) -> Self {
        Self::with_policy(ns, ShellFsPolicyHandle::read_write())
    }

    pub fn with_policy(ns: Arc<Namespace>, policy: ShellFsPolicyHandle) -> Self {
        Self {
            ns,
            policy,
            hook: None,
        }
    }

    pub fn with_policy_and_hook(
        ns: Arc<Namespace>,
        policy: ShellFsPolicyHandle,
        hook: Arc<dyn FsPermissionHook>,
    ) -> Self {
        Self {
            ns,
            policy,
            hook: Some(hook),
        }
    }

    fn check_hook(&self, op: FsOperation, path: &Path) -> Result<(), String> {
        if let Some(hook) = &self.hook {
            hook.check(op, &normalize_path(path))?;
        }
        Ok(())
    }
}

#[async_trait]
impl Builtin for AppCopyBuiltin {
    fn llm_hint(&self) -> Option<&'static str> {
        Some("Clone a Space Kernel app package to a valid reverse-DNS destination directory")
    }

    async fn execute(&self, ctx: BuiltinContext<'_>) -> BashResult<ExecResult> {
        if ctx.args.len() != 2 {
            return Ok(ExecResult::err(
                "usage: app-copy <src_app_dir> <dst_app_dir>\n",
                2,
            ));
        }
        let (Some(src), Some(dst)) = (
            resolve_path(ctx.cwd, &ctx.args[0]),
            resolve_path(ctx.cwd, &ctx.args[1]),
        ) else {
            return Ok(ExecResult::err("app-copy: invalid path\n", 1));
        };
        if !self.policy.is_write_allowed(&dst) {
            return Ok(ExecResult::err(
                format!(
                    "app-copy: permission denied: read-only shell policy for {}\n",
                    dst.display()
                ),
                1,
            ));
        }
        if let Err(reason) = self
            .check_hook(FsOperation::Read, &src)
            .and_then(|()| self.check_hook(FsOperation::Write, &dst))
        {
            return Ok(ExecResult::err(
                format!("app-copy: permission denied: {reason}\n"),
                1,
            ));
        }
        let Some(raw_pkg_id) = dst.file_name().and_then(|n| n.to_str()) else {
            return Ok(ExecResult::err(
                "app-copy: destination must be a valid reverse-DNS package directory\n",
                1,
            ));
        };
        let pkg_id = match UserAppPackageId::parse(raw_pkg_id) {
            Ok(id) => id,
            Err(msg) => return Ok(ExecResult::err(format!("app-copy: {msg}\n"), 1)),
        };

        if dst == src || dst.starts_with(&src) {
            return Ok(ExecResult::err(
                "app-copy: cannot copy a directory into itself or its descendant\n",
                1,
            ));
        }

        // Validate source package.json (JSON object, spaceApp.schemaVersion == 1) BEFORE mutating destination.
        let src_manifest_path = src.join("package.json");
        let bytes = match ctx.fs.read_file(&src_manifest_path).await {
            Ok(bytes) => bytes,
            Err(e) => {
                return Ok(ExecResult::err(
                    format!("app-copy: failed to read package.json: {e}\n"),
                    1,
                ));
            }
        };
        let mut manifest: AppCopyPackageManifest = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(e) => {
                return Ok(ExecResult::err(
                    format!("app-copy: invalid package.json: {e}\n"),
                    1,
                ));
            }
        };
        manifest.name = Some(pkg_id.as_str().to_owned());
        let updated = match serde_json::to_vec_pretty(&manifest) {
            Ok(bytes) => bytes,
            Err(e) => {
                return Ok(ExecResult::err(
                    format!("app-copy: failed to serialize package.json: {e}\n"),
                    1,
                ));
            }
        };

        let managers_only_dst = resolve_managers_only_apps_root(&self.ns, &dst).await;
        if let Some((ref apps_root, ref dst_vfs)) = managers_only_dst {
            let copy_ctx = ManagersOnlyCopyCtx {
                fs: &*ctx.fs,
                ns: &self.ns,
                hook: self.hook.as_ref(),
                apps_root,
            };
            if let Err(e) =
                copy_dir_recursive_managers_only(&copy_ctx, &src, &dst, dst_vfs, true).await
            {
                return Ok(ExecResult::err(format!("app-copy: {e}\n"), 1));
            }
        } else if let Err(e) = copy_dir_recursive(&*ctx.fs, &src, &dst, true).await {
            return Ok(ExecResult::err(format!("app-copy: {e}\n"), 1));
        }

        let manifest_path = dst.join("package.json");
        if let Some((_, ref dst_vfs)) = managers_only_dst {
            let manifest_vfs = match dst_vfs.join_segment("package.json") {
                Ok(p) => p,
                Err(e) => {
                    return Ok(ExecResult::err(
                        format!("app-copy: invalid package.json path: {e}\n"),
                        1,
                    ));
                }
            };
            if let Err(e) = ns_write_managers_only(&self.ns, &manifest_vfs, updated).await {
                return Ok(ExecResult::err(
                    format!("app-copy: failed to write package.json: {e}\n"),
                    1,
                ));
            }
        } else if let Err(e) = ctx.fs.write_file(&manifest_path, &updated).await {
            return Ok(ExecResult::err(
                format!("app-copy: failed to write package.json: {e}\n"),
                1,
            ));
        }
        Ok(ExecResult::ok(format!(
            "copied {} -> {}\n",
            src.display(),
            dst.display()
        )))
    }
}
