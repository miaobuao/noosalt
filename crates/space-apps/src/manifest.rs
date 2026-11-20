use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use space_vfs::{
    MemoryBackend, Namespace, SubtreeBackend, VfsBackend, VfsError, VfsNodeKind, VfsPath,
};

pub const CAP_PROC_MANAGE: &str = "proc.manage";
pub const CAP_PKG_READ: &str = "pkg.read";
pub const CAP_PKG_MANAGE: &str = "pkg.manage";
pub const CAP_SYS_OPEN: &str = "sys.open";
pub const CAP_SYS_SAVE_AS: &str = "sys.save_as";
pub const CAP_PREFS_MANAGE: &str = "prefs.manage";
pub const CAP_HOST_PICK_FILES: &str = "host.pick_files";
pub const CAP_SHELL_EXEC: &str = "shell.exec";
pub const CAP_SERVICE_BACKGROUND: &str = "service.background";

const RESERVED_APP_PREFIXES: &[&str] = &["/sys", "/local", "/open", "/app", "/var", "/dev"];

fn default_schema_version() -> u64 {
    1
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchMode {
    #[default]
    SingleInstance,
    MultiInstance,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RequestedMount {
    pub mount_point: String,
    pub space_subpath: String,
    pub writable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApprovedMount {
    pub mount_point: String,
    pub space_subpath: String,
    pub writable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FileHandlerSpec {
    pub id: String,
    #[serde(default)]
    pub actions: Vec<String>,
    #[serde(default)]
    pub mime_types: Vec<String>,
    #[serde(default)]
    pub extensions: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceSpec {
    pub id: String,
    pub entry: String,
    #[serde(default)]
    pub triggers: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AppBuildSpec {
    pub kind: String,
    #[serde(default)]
    pub entries: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AppManifest {
    #[serde(default = "default_schema_version")]
    pub schema_version: u64,
    pub id: String,
    pub name: String,
    pub version: String,
    pub entry: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub ui_kit: bool,
    #[serde(default)]
    pub launch_mode: LaunchMode,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub requested_mounts: Vec<RequestedMount>,
    #[serde(default)]
    pub file_handlers: Vec<FileHandlerSpec>,
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
    #[serde(default)]
    pub build: Option<AppBuildSpec>,
}

impl AppManifest {
    pub fn parse_validated(bytes: &[u8], expected_id: &str) -> Result<Self, VfsError> {
        let mut manifest: Self = serde_json::from_slice(bytes)
            .map_err(|e| VfsError::InvalidInput(format!("invalid manifest.json: {e}")))?;
        if manifest.schema_version != 1 {
            return Err(VfsError::InvalidInput(format!(
                "unsupported manifest schema_version {}",
                manifest.schema_version
            )));
        }
        manifest.id = expected_id.to_owned();
        if manifest.name.trim().is_empty() {
            return Err(VfsError::InvalidInput(
                "manifest name must not be empty".into(),
            ));
        }
        if manifest.entry.trim().is_empty() {
            return Err(VfsError::InvalidInput(
                "manifest entry must not be empty".into(),
            ));
        }
        let _ = VfsPath::parse("/app")?.join(&manifest.entry)?;
        for mount in &manifest.requested_mounts {
            let _ = validate_app_mount_point(&mount.mount_point)?;
            let _ = VfsPath::parse(&mount.space_subpath)?;
        }
        for svc in &manifest.services {
            if svc.id.trim().is_empty() || svc.entry.trim().is_empty() {
                return Err(VfsError::InvalidInput(
                    "service declaration requires non-empty id and entry".into(),
                ));
            }
            let _ = VfsPath::parse("/app")?.join(&svc.entry)?;
        }
        for handler in &mut manifest.file_handlers {
            handler.actions = handler
                .actions
                .iter()
                .map(|a| a.trim().to_ascii_lowercase())
                .filter(|a| !a.is_empty())
                .collect();
            handler.mime_types = handler
                .mime_types
                .iter()
                .map(|m| m.trim().to_ascii_lowercase())
                .filter(|m| !m.is_empty())
                .collect();
            handler.extensions = handler
                .extensions
                .iter()
                .map(|ext| {
                    let trimmed = ext.trim().to_ascii_lowercase();
                    if trimmed.starts_with('.') {
                        trimmed
                    } else {
                        format!(".{trimmed}")
                    }
                })
                .filter(|ext| ext.len() > 1)
                .collect();
        }
        Ok(manifest)
    }
}

pub fn validate_app_mount_point(mount_point: &str) -> Result<VfsPath, VfsError> {
    let mp = VfsPath::parse(mount_point)?;
    if mp.is_root() {
        return Err(VfsError::PermissionDenied);
    }
    for reserved in RESERVED_APP_PREFIXES {
        let res_path = VfsPath::parse(reserved)?;
        if mp.strip_prefix(&res_path).is_some() {
            return Err(VfsError::PermissionDenied);
        }
    }
    Ok(mp)
}

#[cfg(not(target_arch = "wasm32"))]
type WalkBoxFuture<'a> = Pin<Box<dyn Future<Output = Result<(), VfsError>> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
type WalkBoxFuture<'a> = Pin<Box<dyn Future<Output = Result<(), VfsError>> + 'a>>;

pub(crate) fn collect_tree_entries<'a>(
    backend: &'a dyn VfsBackend,
    rel: &'a VfsPath,
    out: &'a mut Vec<(String, Vec<u8>)>,
) -> WalkBoxFuture<'a> {
    Box::pin(async move {
        let mut entries = backend.readdir(rel).await?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            let child = if rel.is_root() {
                VfsPath::parse(&format!("/{}", entry.name))?
            } else {
                rel.join_segment(&entry.name)?
            };
            if entry.kind == VfsNodeKind::Directory {
                collect_tree_entries(backend, &child, out).await?;
            } else {
                let bytes = backend.read(&child).await?;
                out.push((child.as_str().trim_start_matches('/').to_owned(), bytes));
            }
        }
        Ok(())
    })
}

fn snapshot_dir_into<'a>(
    src: &'a dyn VfsBackend,
    src_path: &'a VfsPath,
    dst_path: &'a VfsPath,
    dst: &'a MemoryBackend,
) -> WalkBoxFuture<'a> {
    Box::pin(async move {
        let mut entries = src.readdir(src_path).await?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            let s_child = if src_path.is_root() {
                VfsPath::parse(&format!("/{}", entry.name))?
            } else {
                src_path.join_segment(&entry.name)?
            };
            let d_child = if dst_path.is_root() {
                VfsPath::parse(&format!("/{}", entry.name))?
            } else {
                dst_path.join_segment(&entry.name)?
            };
            if entry.kind == VfsNodeKind::Directory {
                dst.mkdir(&d_child).await?;
                snapshot_dir_into(src, &s_child, &d_child, dst).await?;
            } else {
                let bytes = src.read(&s_child).await?;
                dst.write(&d_child, &bytes).await?;
            }
        }
        Ok(())
    })
}

struct MemShim(Arc<MemoryBackend>);

impl VfsBackend for MemShim {
    fn stat<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> net_transport::ScopedFuture<'a, Result<space_vfs::VfsStat, VfsError>> {
        self.0.stat(path)
    }
    fn readdir<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> net_transport::ScopedFuture<'a, Result<Vec<space_vfs::VfsDirEntry>, VfsError>> {
        self.0.readdir(path)
    }
    fn read<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> net_transport::ScopedFuture<'a, Result<Vec<u8>, VfsError>> {
        self.0.read(path)
    }
    fn write<'a>(
        &'a self,
        path: &'a VfsPath,
        data: &'a [u8],
    ) -> net_transport::ScopedFuture<'a, Result<(), VfsError>> {
        self.0.write(path, data)
    }
    fn mkdir<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> net_transport::ScopedFuture<'a, Result<(), VfsError>> {
        self.0.mkdir(path)
    }
    fn remove<'a>(
        &'a self,
        path: &'a VfsPath,
    ) -> net_transport::ScopedFuture<'a, Result<(), VfsError>> {
        self.0.remove(path)
    }
    fn rename<'a>(
        &'a self,
        from: &'a VfsPath,
        to: &'a VfsPath,
    ) -> net_transport::ScopedFuture<'a, Result<(), VfsError>> {
        self.0.rename(from, to)
    }
}

/// Deterministically hash every file path and payload inside an app directory.
pub async fn compute_app_tree_hash(
    backend: &dyn VfsBackend,
    app_root: &VfsPath,
) -> Result<[u8; 32], VfsError> {
    let mem = Arc::new(MemoryBackend::new());
    snapshot_dir_into(backend, app_root, &VfsPath::root(), &mem).await?;
    let sub = SubtreeBackend::new(Arc::new(MemShim(mem)), VfsPath::root());
    let mut files = Vec::new();
    collect_tree_entries(&sub, &VfsPath::root(), &mut files).await?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"noosalt-app-tree-v1\0");
    for (rel, bytes) in files {
        hasher.update(b"F\0");
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(&(bytes.len() as u64).to_be_bytes());
        hasher.update(&bytes);
        hasher.update(b"\0");
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Build an application inside an ephemeral sandboxed 9P namespace
/// (`/src` ReadOnly `SubtreeBackend`, `/out` ReadWrite `MemoryBackend`).
pub async fn build_app_sandboxed(
    space_backend: Arc<dyn VfsBackend>,
    app_src_path: &VfsPath,
    manifest: &AppManifest,
) -> Result<(Arc<MemoryBackend>, String), VfsError> {
    let src_subtree: Arc<dyn VfsBackend> =
        Arc::new(SubtreeBackend::new(space_backend, app_src_path.clone()));
    let out_mem = Arc::new(MemoryBackend::new());

    let build_ns = Namespace::new();
    build_ns.bind(VfsPath::parse("/src")?, src_subtree, false, "src-ro")?;
    build_ns.bind(VfsPath::parse("/out")?, out_mem.clone(), true, "out-rw")?;

    let mut files = Vec::new();
    let src_root = VfsPath::parse("/src")?;
    let mut queue = vec![src_root];
    let mut dirs_to_create = BTreeSet::new();
    while let Some(cur) = queue.pop() {
        let mut entries = build_ns.readdir(&cur).await?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            let src_child = cur.join_segment(&entry.name)?;
            let rel = src_child
                .strip_prefix(&VfsPath::parse("/src")?)
                .ok_or(VfsError::InvalidPath)?;
            let out_child = if rel.is_root() {
                VfsPath::parse("/out")?
            } else {
                VfsPath::parse("/out")?.join(rel.as_str().trim_start_matches('/'))?
            };
            if entry.kind == VfsNodeKind::Directory {
                dirs_to_create.insert(out_child);
                queue.push(src_child);
            } else {
                let data = build_ns.read(&src_child).await?;
                files.push((out_child, data));
            }
        }
    }
    for dir in dirs_to_create {
        build_ns.mkdir(&dir).await?;
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"noosalt-build-out-v1\0");
    hasher.update(manifest.entry.as_bytes());
    hasher.update(b"\0");
    for (dst, bytes) in files {
        build_ns.write(&dst, &bytes).await?;
        hasher.update(dst.as_str().as_bytes());
        hasher.update(b"\0");
        hasher.update(&bytes);
        hasher.update(b"\0");
    }

    let entry_out = VfsPath::parse("/out")?.join(&manifest.entry)?;
    let _ = build_ns.stat(&entry_out).await?;
    for svc in &manifest.services {
        let svc_out = VfsPath::parse("/out")?.join(&svc.entry)?;
        let _ = build_ns.stat(&svc_out).await?;
    }
    build_ns.invalidate();
    Ok((out_mem, hex::encode(hasher.finalize().as_bytes())))
}
