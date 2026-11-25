use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use bashkit::{
    Builtin, BuiltinContext, ExecResult, FileSystem, Result as BashResult, normalize_path,
};
use crdt_doc::{CrdtDoc, DocEdit};
use space_vfs::{Namespace, VfsError, VfsNodeKind, VfsPath, VfsWritePolicy};

use crate::permission_fs::ShellFsPolicyHandle;

const MAX_PACKAGE_ID_LEN: usize = 128;

pub fn is_valid_package_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_PACKAGE_ID_LEN {
        return false;
    }
    let segments: Vec<&str> = id.split('.').collect();
    if segments.len() < 3 {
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

pub fn is_reserved_system_package(id: &str) -> bool {
    id == "com.noosalt" || id.starts_with("com.noosalt.")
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

/// Builtin command `crdt` for inspecting, editing, and snapshotting `.noocrdt`
/// documents directly inside the capability-scoped virtual filesystem.
pub struct CrdtBuiltin;

#[async_trait]
impl Builtin for CrdtBuiltin {
    fn llm_hint(&self) -> Option<&'static str> {
        Some(
            "Inspect, edit, and snapshot Loro .noocrdt files (init|show|insert|delete|set|shallow|clean)",
        )
    }

    async fn execute(&self, ctx: BuiltinContext<'_>) -> BashResult<ExecResult> {
        let Some(sub) = ctx.args.first().map(String::as_str) else {
            return Ok(ExecResult::err(
                "usage: crdt <init|show|insert|delete|set|shallow|clean> <path> [...]\n",
                2,
            ));
        };
        let load = |path: PathBuf| {
            let fs = ctx.fs.clone();
            async move {
                let bytes = fs.read_file(&path).await?;
                if bytes.is_empty() {
                    Ok::<CrdtDoc, bashkit::Error>(CrdtDoc::new())
                } else {
                    CrdtDoc::from_snapshot(&bytes)
                        .map_err(|e| std::io::Error::other(e.to_string()).into())
                }
            }
        };
        match sub {
            "init" => {
                let Some(raw) = ctx.args.get(1) else {
                    return Ok(ExecResult::err("usage: crdt init <path>\n", 2));
                };
                let Some(path) = resolve_path(ctx.cwd, raw) else {
                    return Ok(ExecResult::err("crdt: invalid path\n", 1));
                };
                let doc = CrdtDoc::new();
                let snap = match doc.export_snapshot() {
                    Ok(bytes) => bytes,
                    Err(e) => return Ok(ExecResult::err(format!("crdt: {e}\n"), 1)),
                };
                if let Err(e) = ctx.fs.write_file(&path, &snap).await {
                    return Ok(ExecResult::err(format!("crdt: {e}\n"), 1));
                }
                Ok(ExecResult::ok(format!("{}\n", doc.to_json_summary())))
            }
            "show" => {
                let Some(raw) = ctx.args.get(1) else {
                    return Ok(ExecResult::err("usage: crdt show <path>\n", 2));
                };
                let Some(path) = resolve_path(ctx.cwd, raw) else {
                    return Ok(ExecResult::err("crdt: invalid path\n", 1));
                };
                match load(path).await {
                    Ok(doc) => Ok(ExecResult::ok(format!("{}\n", doc.to_json_summary()))),
                    Err(e) => Ok(ExecResult::err(format!("crdt: {e}\n"), 1)),
                }
            }
            "insert" => {
                if ctx.args.len() < 4 {
                    return Ok(ExecResult::err(
                        "usage: crdt insert <path> <pos> <text>\n",
                        2,
                    ));
                }
                let Some(path) = resolve_path(ctx.cwd, &ctx.args[1]) else {
                    return Ok(ExecResult::err("crdt: invalid path\n", 1));
                };
                let Ok(pos) = ctx.args[2].parse::<usize>() else {
                    return Ok(ExecResult::err("crdt: invalid pos\n", 2));
                };
                let mut doc = match ctx.fs.exists(&path).await {
                    Ok(true) => match load(path.clone()).await {
                        Ok(d) => d,
                        Err(e) => return Ok(ExecResult::err(format!("crdt: {e}\n"), 1)),
                    },
                    Ok(false) => CrdtDoc::new(),
                    Err(e) => return Ok(ExecResult::err(format!("crdt: {e}\n"), 1)),
                };
                let text = ctx.args[3..].join(" ");
                if let Err(e) = doc.apply_edit(DocEdit::TextInsert { pos, text }) {
                    return Ok(ExecResult::err(format!("crdt: {e}\n"), 1));
                }
                let snap = match doc.export_snapshot() {
                    Ok(bytes) => bytes,
                    Err(e) => return Ok(ExecResult::err(format!("crdt: {e}\n"), 1)),
                };
                if let Err(e) = ctx.fs.write_file(&path, &snap).await {
                    return Ok(ExecResult::err(format!("crdt: {e}\n"), 1));
                }
                Ok(ExecResult::ok(format!("{}\n", doc.to_json_summary())))
            }
            "delete" => {
                if ctx.args.len() < 4 {
                    return Ok(ExecResult::err(
                        "usage: crdt delete <path> <pos> <len>\n",
                        2,
                    ));
                }
                let Some(path) = resolve_path(ctx.cwd, &ctx.args[1]) else {
                    return Ok(ExecResult::err("crdt: invalid path\n", 1));
                };
                let (Ok(pos), Ok(len)) =
                    (ctx.args[2].parse::<usize>(), ctx.args[3].parse::<usize>())
                else {
                    return Ok(ExecResult::err("crdt: invalid pos/len\n", 2));
                };
                let mut doc = match load(path.clone()).await {
                    Ok(d) => d,
                    Err(e) => return Ok(ExecResult::err(format!("crdt: {e}\n"), 1)),
                };
                if let Err(e) = doc.apply_edit(DocEdit::TextDelete { pos, len }) {
                    return Ok(ExecResult::err(format!("crdt: {e}\n"), 1));
                }
                let snap = match doc.export_snapshot() {
                    Ok(bytes) => bytes,
                    Err(e) => return Ok(ExecResult::err(format!("crdt: {e}\n"), 1)),
                };
                if let Err(e) = ctx.fs.write_file(&path, &snap).await {
                    return Ok(ExecResult::err(format!("crdt: {e}\n"), 1));
                }
                Ok(ExecResult::ok(format!("{}\n", doc.to_json_summary())))
            }
            "set" => {
                if ctx.args.len() < 4 {
                    return Ok(ExecResult::err("usage: crdt set <path> <key> <value>\n", 2));
                }
                let Some(path) = resolve_path(ctx.cwd, &ctx.args[1]) else {
                    return Ok(ExecResult::err("crdt: invalid path\n", 1));
                };
                let mut doc = match ctx.fs.exists(&path).await {
                    Ok(true) => match load(path.clone()).await {
                        Ok(d) => d,
                        Err(e) => return Ok(ExecResult::err(format!("crdt: {e}\n"), 1)),
                    },
                    Ok(false) => CrdtDoc::new(),
                    Err(e) => return Ok(ExecResult::err(format!("crdt: {e}\n"), 1)),
                };
                let value = serde_json::Value::String(ctx.args[3..].join(" "));
                if let Err(e) = doc.apply_edit(DocEdit::MapSet {
                    key: ctx.args[2].clone(),
                    value,
                }) {
                    return Ok(ExecResult::err(format!("crdt: {e}\n"), 1));
                }
                let snap = match doc.export_snapshot() {
                    Ok(bytes) => bytes,
                    Err(e) => return Ok(ExecResult::err(format!("crdt: {e}\n"), 1)),
                };
                if let Err(e) = ctx.fs.write_file(&path, &snap).await {
                    return Ok(ExecResult::err(format!("crdt: {e}\n"), 1));
                }
                Ok(ExecResult::ok(format!("{}\n", doc.to_json_summary())))
            }
            "shallow" | "clean" => {
                if ctx.args.len() < 3 {
                    return Ok(ExecResult::err(
                        format!("usage: crdt {sub} <src> <dst>\n"),
                        2,
                    ));
                }
                let (Some(src), Some(dst)) = (
                    resolve_path(ctx.cwd, &ctx.args[1]),
                    resolve_path(ctx.cwd, &ctx.args[2]),
                ) else {
                    return Ok(ExecResult::err("crdt: invalid path\n", 1));
                };
                let doc = match load(src).await {
                    Ok(d) => d,
                    Err(e) => return Ok(ExecResult::err(format!("crdt: {e}\n"), 1)),
                };
                let exported = if sub == "shallow" {
                    doc.export_shallow_snapshot(&doc.frontiers())
                } else {
                    doc.export_clean_snapshot()
                };
                let bytes = match exported {
                    Ok(b) => b,
                    Err(e) => return Ok(ExecResult::err(format!("crdt: {e}\n"), 1)),
                };
                if let Err(e) = ctx.fs.write_file(&dst, &bytes).await {
                    return Ok(ExecResult::err(format!("crdt: {e}\n"), 1));
                }
                let label = if sub == "shallow" {
                    "causal shallow snapshot"
                } else {
                    "clean anonymous snapshot"
                };
                Ok(ExecResult::ok(format!(
                    "exported {label} to {}\n",
                    dst.display()
                )))
            }
            other => Ok(ExecResult::err(
                format!("crdt: unknown subcommand '{other}'\n"),
                2,
            )),
        }
    }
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

fn dst_space_apps_vfs_path(dst: &Path) -> Option<VfsPath> {
    let raw = dst.to_str()?;
    let vfs = VfsPath::parse(raw).ok()?;
    let apps_root = VfsPath::parse("/space/apps").ok()?;
    if let Some(rel) = vfs.strip_prefix(&apps_root)
        && !rel.is_root()
    {
        Some(vfs)
    } else {
        None
    }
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

async fn ensure_space_apps_ancestors(ns: &Arc<Namespace>, dst_vfs: &VfsPath) -> BashResult<()> {
    let apps_root = VfsPath::parse("/space/apps").map_err(vfs_to_bash_err)?;
    ensure_managers_only_dir(ns, &apps_root).await?;
    if let Some(parent) = dst_vfs.parent()
        && let Some(rel) = parent.strip_prefix(&apps_root)
    {
        let mut cursor = apps_root;
        for seg in rel.segments() {
            cursor = cursor.join_segment(seg).map_err(vfs_to_bash_err)?;
            ensure_managers_only_dir(ns, &cursor).await?;
        }
    }
    Ok(())
}

fn copy_dir_recursive_managers_only<'a>(
    fs: &'a dyn FileSystem,
    ns: &'a Arc<Namespace>,
    src: &'a Path,
    dst: &'a Path,
    dst_vfs: &'a VfsPath,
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
            ensure_space_apps_ancestors(ns, dst_vfs).await?;
            if mkdir_root {
                ensure_managers_only_dir(ns, dst_vfs).await?;
            }
            let entries = fs.read_dir(src).await?;
            for entry in entries {
                let s_child = src.join(&entry.name);
                let d_child = dst.join(&entry.name);
                let d_child_vfs = dst_vfs.join_segment(&entry.name).map_err(vfs_to_bash_err)?;
                if entry.metadata.file_type.is_dir() {
                    copy_dir_recursive_managers_only(
                        fs,
                        ns,
                        &s_child,
                        &d_child,
                        &d_child_vfs,
                        true,
                    )
                    .await?;
                } else {
                    let bytes = fs.read_file(&s_child).await?;
                    ns_write_managers_only(ns, &d_child_vfs, bytes).await?;
                }
            }
            Ok(())
        } else {
            ensure_space_apps_ancestors(ns, dst_vfs).await?;
            let bytes = fs.read_file(src).await?;
            ns_write_managers_only(ns, dst_vfs, bytes).await?;
            Ok(())
        }
    })
}

/// Builtin command `app-copy` clones a malleable app package directory while
/// enforcing reverse-DNS package naming, rejecting reserved `com.noosalt.*`,
/// and enforcing `ManagersOnly` write policy under `/space/apps`.
pub struct AppCopyBuiltin {
    ns: Arc<Namespace>,
    policy: ShellFsPolicyHandle,
}

impl AppCopyBuiltin {
    pub fn new(ns: Arc<Namespace>) -> Self {
        Self::with_policy(ns, ShellFsPolicyHandle::read_write())
    }

    pub fn with_policy(ns: Arc<Namespace>, policy: ShellFsPolicyHandle) -> Self {
        Self { ns, policy }
    }
}

#[async_trait]
impl Builtin for AppCopyBuiltin {
    fn llm_hint(&self) -> Option<&'static str> {
        Some("Clone a Noosalt app package to a valid reverse-DNS destination directory")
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
        let Some(pkg_id) = dst.file_name().and_then(|n| n.to_str()) else {
            return Ok(ExecResult::err(
                "app-copy: destination must be a valid reverse-DNS package directory\n",
                1,
            ));
        };
        if !is_valid_package_id(pkg_id) {
            return Ok(ExecResult::err(
                format!(
                    "app-copy: invalid reverse-DNS package id '{pkg_id}' (expected e.g. u.<hex>.my-app)\n"
                ),
                1,
            ));
        }
        if is_reserved_system_package(pkg_id) {
            return Ok(ExecResult::err(
                format!(
                    "app-copy: permission denied: '{pkg_id}' uses reserved com.noosalt namespace\n"
                ),
                1,
            ));
        }

        let space_apps_dst = dst_space_apps_vfs_path(&dst);
        if let Some(ref dst_vfs) = space_apps_dst {
            if let Err(e) =
                copy_dir_recursive_managers_only(&*ctx.fs, &self.ns, &src, &dst, dst_vfs, true)
                    .await
            {
                return Ok(ExecResult::err(format!("app-copy: {e}\n"), 1));
            }
        } else if let Err(e) = copy_dir_recursive(&*ctx.fs, &src, &dst, true).await {
            return Ok(ExecResult::err(format!("app-copy: {e}\n"), 1));
        }

        let manifest_path = dst.join("manifest.json");
        let bytes = match ctx.fs.read_file(&manifest_path).await {
            Ok(bytes) => bytes,
            Err(e) => {
                return Ok(ExecResult::err(
                    format!("app-copy: failed to read manifest.json: {e}\n"),
                    1,
                ));
            }
        };
        let mut json: serde_json::Value = match serde_json::from_slice(&bytes) {
            Ok(v) => v,
            Err(e) => {
                return Ok(ExecResult::err(
                    format!("app-copy: invalid manifest.json: {e}\n"),
                    1,
                ));
            }
        };
        let Some(obj) = json.as_object_mut() else {
            return Ok(ExecResult::err(
                "app-copy: manifest.json root must be a JSON object\n",
                1,
            ));
        };
        obj.insert("id".into(), serde_json::Value::String(pkg_id.to_owned()));
        let updated = match serde_json::to_vec_pretty(&json) {
            Ok(bytes) => bytes,
            Err(e) => {
                return Ok(ExecResult::err(
                    format!("app-copy: failed to serialize manifest.json: {e}\n"),
                    1,
                ));
            }
        };
        if let Some(ref dst_vfs) = space_apps_dst {
            let manifest_vfs = match dst_vfs.join_segment("manifest.json") {
                Ok(p) => p,
                Err(e) => {
                    return Ok(ExecResult::err(
                        format!("app-copy: invalid manifest path: {e}\n"),
                        1,
                    ));
                }
            };
            if let Err(e) = ns_write_managers_only(&self.ns, &manifest_vfs, updated).await {
                return Ok(ExecResult::err(
                    format!("app-copy: failed to write manifest.json: {e}\n"),
                    1,
                ));
            }
        } else if let Err(e) = ctx.fs.write_file(&manifest_path, &updated).await {
            return Ok(ExecResult::err(
                format!("app-copy: failed to write manifest.json: {e}\n"),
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
