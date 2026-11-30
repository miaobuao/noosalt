use std::collections::BTreeSet;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use space_vfs::{
    MemoryBackend, Namespace, SubtreeBackend, VfsBackend, VfsError, VfsNodeKind, VfsPath,
};

use super::AppManifest;

const RESERVED_APP_PREFIXES: &[&str] = &[
    "/sys", "/local", "/open", "/app", "/var", "/dev", "/data", "/spaces", "/domains", "/ctx",
    "/etc", "/home",
];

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

pub(crate) async fn collect_tree_entries(
    backend: &dyn VfsBackend,
    rel: &VfsPath,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), VfsError> {
    const MAX_CONCURRENT_READS: usize = 8;

    let prefix = rel.as_str().trim_start_matches('/').to_owned();
    let mut files = Vec::new();
    collect_tree_file_paths(backend, rel, prefix, &mut files).await?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    out.reserve(files.len());
    for chunk in files.chunks(MAX_CONCURRENT_READS) {
        let mut futs: Vec<_> = chunk
            .iter()
            .map(|(_, path)| Some(backend.read(path)))
            .collect();
        let mut results: Vec<Option<Result<Vec<u8>, VfsError>>> =
            (0..chunk.len()).map(|_| None).collect();

        std::future::poll_fn(|cx| {
            let mut all_done = true;
            for (slot, fut_opt) in results.iter_mut().zip(futs.iter_mut()) {
                if let Some(fut) = fut_opt.as_mut() {
                    match fut.as_mut().poll(cx) {
                        std::task::Poll::Ready(res) => {
                            *slot = Some(res);
                            *fut_opt = None;
                        }
                        std::task::Poll::Pending => {
                            all_done = false;
                        }
                    }
                }
            }
            if all_done {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        })
        .await;

        for ((rel_path, _), res_opt) in chunk.iter().zip(results) {
            let res = res_opt.ok_or_else(|| {
                VfsError::Backend("concurrent VFS read completed without result".into())
            })?;
            let bytes = res?;
            out.push((rel_path.clone(), bytes));
        }
    }
    Ok(())
}

fn collect_tree_file_paths<'a>(
    backend: &'a dyn VfsBackend,
    dir: &'a VfsPath,
    prefix: String,
    out: &'a mut Vec<(String, VfsPath)>,
) -> WalkBoxFuture<'a> {
    Box::pin(async move {
        let mut entries = backend.readdir(dir).await?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            let child_full = dir.join_validated_segment(&entry.name);
            let child_rel = if prefix.is_empty() {
                entry.name.into_string()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            if entry.kind == VfsNodeKind::Directory {
                collect_tree_file_paths(backend, &child_full, child_rel, out).await?;
            } else {
                out.push((child_rel, child_full));
            }
        }
        Ok(())
    })
}

/// Deterministically hash every file path and payload inside an app directory.
pub async fn compute_app_tree_hash(
    backend: &dyn VfsBackend,
    app_root: &VfsPath,
) -> Result<[u8; 32], VfsError> {
    let mut files = Vec::new();
    collect_tree_file_paths(backend, app_root, String::new(), &mut files).await?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"spacekernel/app-tree/v1\0");
    for (rel, full_path) in files {
        let bytes = backend.read(&full_path).await?;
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
            let src_child = cur.join_validated_segment(&entry.name);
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
    hasher.update(b"spacekernel/build-out/v1\0");
    hasher.update(manifest.entry.as_bytes());
    hasher.update(b"\0");
    for (dst, bytes) in files {
        build_ns.write(&dst, &bytes).await?;
        hasher.update(dst.as_str().as_bytes());
        hasher.update(b"\0");
        hasher.update(&bytes);
        hasher.update(b"\0");
    }

    for unit in &manifest.units {
        let unit_out = VfsPath::parse("/out")?.join(&unit.entry)?;
        let _ = build_ns.stat(&unit_out).await?;
    }
    let icon_out = VfsPath::parse("/out")?.join(&manifest.icon)?;
    let icon_bytes = build_ns.read(&icon_out).await?;
    let icon_name = icon_out.file_name().unwrap_or_default();
    if icon_bytes.is_empty() {
        build_ns.invalidate();
        return Err(VfsError::InvalidInput(
            "package icon cannot be empty".into(),
        ));
    }
    crate::runtime_services::space_meta::validate_and_encode_icon(icon_name, &icon_bytes)?;
    build_ns.invalidate();
    Ok((out_mem, hex::encode(hasher.finalize().as_bytes())))
}

pub(crate) fn guess_bundle_mime(rel_path: &str, bytes: &[u8]) -> String {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    match crate::runtime_services::content_type::normalize_extension(file_name).as_str() {
        ".html" | ".htm" => "text/html; charset=utf-8".to_owned(),
        ".js" | ".mjs" => "text/javascript; charset=utf-8".to_owned(),
        ".css" => "text/css; charset=utf-8".to_owned(),
        ".json" => "application/json; charset=utf-8".to_owned(),
        ".svg" => "image/svg+xml".to_owned(),
        ".png" => "image/png".to_owned(),
        ".webp" => "image/webp".to_owned(),
        ".jpg" | ".jpeg" => "image/jpeg".to_owned(),
        ".gif" => "image/gif".to_owned(),
        ".wasm" => "application/wasm".to_owned(),
        ".woff2" => "font/woff2".to_owned(),
        _ => crate::runtime_services::content_type::sniff_content_type(file_name, bytes).mime,
    }
}

pub(crate) async fn load_safe_icon_data_url(
    backend: &dyn VfsBackend,
    app_root: &VfsPath,
    icon_rel: &str,
) -> Option<String> {
    let rel = icon_rel.trim();
    if rel.is_empty() {
        return None;
    }
    let icon_path = app_root.join(rel).ok()?;
    let file_name = icon_path.file_name().unwrap_or_default();
    let bytes = backend.read(&icon_path).await.ok()?;
    if bytes.is_empty() {
        return None;
    }
    crate::runtime_services::space_meta::validate_and_encode_icon(file_name, &bytes)
        .ok()
        .map(|(_, url)| url)
}

pub(crate) async fn require_valid_package_icon(
    backend: &dyn VfsBackend,
    app_root: &VfsPath,
    icon_rel: &str,
) -> Result<String, VfsError> {
    let rel = icon_rel.trim();
    if rel.is_empty() {
        return Err(VfsError::InvalidInput(
            "package icon path cannot be empty".into(),
        ));
    }
    let icon_path = app_root.join(rel)?;
    let file_name = icon_path.file_name().unwrap_or_default();
    let bytes = backend.read(&icon_path).await?;
    if bytes.is_empty() {
        return Err(VfsError::InvalidInput(
            "package icon cannot be empty".into(),
        ));
    }
    crate::runtime_services::space_meta::validate_and_encode_icon(file_name, &bytes)
        .map(|(_, url)| url)
}
