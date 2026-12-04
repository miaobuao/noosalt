//! Plaintext Space content export and independent clean-device verification.
//!
//! Exports user-owned Space files, attachments, boards, and append-only logs
//! (chat/profile streams) into a self-contained directory accompanied by a
//! versioned `manifest.json` containing per-file SHA-256 digests.
//!
//! Security boundary: strictly excludes private configuration directories
//! (`.config`, `.local`, `.meta`), credential/API-key files, and any identity
//! or recovery secret material.

#[cfg(not(target_arch = "wasm32"))]
use std::collections::BTreeSet;
#[cfg(not(target_arch = "wasm32"))]
use std::fs::{self, File};
#[cfg(not(target_arch = "wasm32"))]
use std::io::{Read, Write};
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Component, Path, PathBuf};
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;

#[cfg(not(target_arch = "wasm32"))]
use base64::Engine as _;
#[cfg(not(target_arch = "wasm32"))]
use peer_fabric::{FabricDataPlane, SpaceId};
use serde::Serialize;
#[cfg(not(target_arch = "wasm32"))]
use sha2::{Digest, Sha256};
#[cfg(not(target_arch = "wasm32"))]
use space_fs::{FsBackend, FsLogReadDirection, FsNodeKind, FsPath};
#[cfg(not(target_arch = "wasm32"))]
use web_time::{SystemTime, UNIX_EPOCH};

use super::error::{ClientError, ClientErrorCode};
#[cfg(not(target_arch = "wasm32"))]
use super::host::get_node;
use super::host::run_on_runtime;
#[cfg(not(target_arch = "wasm32"))]
use crate::fs::{KERNEL_RESERVED_ROOT_DIR, SpaceFsBackend};

pub const SPACE_EXPORT_SCHEMA_VERSION: u32 = 1;
#[cfg(not(target_arch = "wasm32"))]
const EXPORT_READ_CHUNK_BYTES: u64 = 256 * 1024;
#[cfg(not(target_arch = "wasm32"))]
const EXPORT_LOG_PAGE_LIMIT: u32 = 256;
#[cfg(not(target_arch = "wasm32"))]
const MAX_EXPORT_DEPTH: usize = 64;

#[cfg(not(target_arch = "wasm32"))]
const ALWAYS_EXCLUDED_KERNEL_DIRS: &[&str] = &[KERNEL_RESERVED_ROOT_DIR];

#[cfg(not(target_arch = "wasm32"))]
const DEFAULT_EXCLUDED_DIR_NAMES: &[&str] = &[".config", ".local", ".meta"];

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SpaceExportOptions {
    pub source_path: Option<String>,
    pub exclude_dir_names: Vec<String>,
    pub include_private_dirs: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SpaceExportEntryKind {
    File,
    AppendLog,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SpaceExportEntry {
    pub path: String,
    pub source_fs_path: String,
    pub kind: SpaceExportEntryKind,
    pub size_bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SpaceExportManifest {
    pub schema_version: u32,
    pub space_hex: String,
    pub exported_at_ms: u64,
    pub excluded_paths: Vec<String>,
    pub entries: Vec<SpaceExportEntry>,
}

impl SpaceExportManifest {
    /// Parses and version-gates a `manifest.json` document (rejects unknown schema versions).
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ClientError> {
        let val: serde_json::Value = serde_json::from_slice(bytes).map_err(|e| {
            ClientError::invalid_input(format!("invalid export manifest JSON: {e}"))
        })?;
        let obj = val
            .as_object()
            .ok_or_else(|| ClientError::invalid_input("export manifest must be a JSON object"))?;
        let ver_u64 = obj
            .get("schema_version")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| {
                ClientError::invalid_input("export manifest missing integer schema_version")
            })?;
        let schema_version = u32::try_from(ver_u64).map_err(|_| {
            ClientError::new(
                ClientErrorCode::StorageVersionTooNew,
                "schema_version overflow",
            )
        })?;
        if schema_version > SPACE_EXPORT_SCHEMA_VERSION {
            return Err(ClientError::new(
                ClientErrorCode::StorageVersionTooNew,
                format!(
                    "export manifest schema_version {schema_version} is newer than supported {SPACE_EXPORT_SCHEMA_VERSION}"
                ),
            ));
        }
        if schema_version != SPACE_EXPORT_SCHEMA_VERSION {
            return Err(ClientError::invalid_input(format!(
                "unsupported export manifest schema_version {schema_version}"
            )));
        }
        let space_hex = obj
            .get("space_hex")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| ClientError::invalid_input("export manifest missing space_hex"))?
            .to_owned();
        let exported_at_ms = obj
            .get("exported_at_ms")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| ClientError::invalid_input("export manifest missing exported_at_ms"))?;
        let excluded_paths = obj
            .get("excluded_paths")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| ClientError::invalid_input("export manifest missing excluded_paths"))?
            .iter()
            .map(|v| {
                v.as_str()
                    .map(ToOwned::to_owned)
                    .ok_or_else(|| ClientError::invalid_input("excluded_paths must be strings"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let raw_entries = obj
            .get("entries")
            .and_then(serde_json::Value::as_array)
            .ok_or_else(|| ClientError::invalid_input("export manifest missing entries"))?;
        let mut entries = Vec::with_capacity(raw_entries.len());
        for item in raw_entries {
            let e = item
                .as_object()
                .ok_or_else(|| ClientError::invalid_input("manifest entry must be an object"))?;
            let path = e
                .get("path")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| ClientError::invalid_input("entry missing path"))?
                .to_owned();
            let source_fs_path = e
                .get("source_fs_path")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| ClientError::invalid_input("entry missing source_fs_path"))?
                .to_owned();
            let kind = match e.get("kind").and_then(serde_json::Value::as_str) {
                Some("file") => SpaceExportEntryKind::File,
                Some("append_log") => SpaceExportEntryKind::AppendLog,
                other => {
                    return Err(ClientError::invalid_input(format!(
                        "unsupported export entry kind: {other:?}"
                    )));
                }
            };
            let size_bytes = e
                .get("size_bytes")
                .and_then(serde_json::Value::as_u64)
                .ok_or_else(|| ClientError::invalid_input("entry missing size_bytes"))?;
            let sha256 = e
                .get("sha256")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| ClientError::invalid_input("entry missing sha256"))?
                .to_owned();
            entries.push(SpaceExportEntry {
                path,
                source_fs_path,
                kind,
                size_bytes,
                sha256,
            });
        }
        Ok(Self {
            schema_version,
            space_hex,
            exported_at_ms,
            excluded_paths,
            entries,
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn is_excluded_secret_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.ends_with(".recovery.json")
        || lower.ends_with(".recovery")
        || lower == "identity.key"
        || lower == "dedicated_blind_nodes.json"
}

#[cfg(not(target_arch = "wasm32"))]
fn now_wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

#[cfg(not(target_arch = "wasm32"))]
fn resolve_safe_export_path(base: &Path, rel: &str) -> Result<PathBuf, ClientError> {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') {
        return Err(ClientError::invalid_input(format!(
            "invalid relative export path '{rel}'"
        )));
    }
    let mut out = base.to_path_buf();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            _ => {
                return Err(ClientError::invalid_input(format!(
                    "disallowed path component in export path '{rel}'"
                )));
            }
        }
    }
    Ok(out)
}

#[cfg(not(target_arch = "wasm32"))]
async fn run_blocking_io<T, F>(label: &'static str, f: F) -> Result<T, ClientError>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T, ClientError> + Send + 'static,
{
    tokio::task::spawn_blocking(f).await.map_err(|e| {
        ClientError::new(
            ClientErrorCode::StorageError,
            format!("{label} blocking task failed: {e}"),
        )
    })?
}

#[cfg(not(target_arch = "wasm32"))]
async fn export_regular_file(
    backend: &SpaceFsBackend,
    fs_path: &FsPath,
    dest_file: &Path,
) -> Result<(u64, String), ClientError> {
    let dest_owned = dest_file.to_path_buf();
    let mut out = run_blocking_io("create export file", move || {
        if let Some(parent) = dest_owned.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("mkdir export parent: {e}"),
                )
            })?;
        }
        File::create(&dest_owned).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("create export file: {e}"),
            )
        })
    })
    .await?;
    let mut hasher = Sha256::new();
    let mut offset: u64 = 0;
    loop {
        let chunk = backend
            .read_range(fs_path, offset, EXPORT_READ_CHUNK_BYTES)
            .await
            .map_err(|e| ClientError::from_fs("export read_range", &e))?;
        let eof = chunk.eof();
        let data = chunk.into_data();
        if !data.is_empty() {
            hasher.update(&data);
            let step = u64::try_from(data.len()).unwrap_or(u64::MAX);
            out = run_blocking_io("write export file", move || {
                out.write_all(&data).map_err(|e| {
                    ClientError::new(
                        ClientErrorCode::StorageError,
                        format!("write export file: {e}"),
                    )
                })?;
                Ok(out)
            })
            .await?;
            offset = offset.saturating_add(step);
        } else {
            break;
        }
        if eof {
            break;
        }
    }
    run_blocking_io("flush export file", move || {
        out.flush().map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("flush export file: {e}"),
            )
        })
    })
    .await?;
    Ok((offset, hex::encode(hasher.finalize())))
}

#[cfg(not(target_arch = "wasm32"))]
async fn export_append_log(
    backend: &SpaceFsBackend,
    fs_path: &FsPath,
    dest_file: &Path,
) -> Result<(u64, String), ClientError> {
    let dest_owned = dest_file.to_path_buf();
    let mut out = run_blocking_io("create export log", move || {
        if let Some(parent) = dest_owned.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("mkdir export log parent: {e}"),
                )
            })?;
        }
        File::create(&dest_owned).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("create export log: {e}"),
            )
        })
    })
    .await?;
    let mut hasher = Sha256::new();
    let mut total_bytes: u64 = 0;
    let mut cursor: Option<String> = None;

    loop {
        let page = backend
            .read_log(
                fs_path,
                cursor.as_deref(),
                EXPORT_LOG_PAGE_LIMIT,
                FsLogReadDirection::Forward,
            )
            .await
            .map_err(|e| ClientError::from_fs("export read_log", &e))?;
        let mut page_buf = Vec::new();
        for ev in page.events {
            let (body_utf8, body_base64) = match ev.body() {
                Some(bytes) => match std::str::from_utf8(bytes) {
                    Ok(text) => (Some(text.to_owned()), None),
                    Err(_) => (
                        None,
                        Some(base64::engine::general_purpose::STANDARD.encode(bytes)),
                    ),
                },
                None => (None, None),
            };
            let line_obj = serde_json::json!({
                "subkey_id_hex": ev.subkey_id_hex,
                "author_user_hex": ev.author_user_hex,
                "latest_causal_height": ev.latest_causal_height,
                "latest_record_hex": ev.latest_record_hex,
                "redacted": ev.is_redacted(),
                "has_conflict": ev.has_conflict(),
                "body_utf8": body_utf8,
                "body_base64": body_base64,
            });
            let line = serde_json::to_vec(&line_obj)
                .map_err(|e| ClientError::internal(format!("serialize export log line: {e}")))?;
            page_buf.extend_from_slice(&line);
            page_buf.push(b'\n');
        }
        if !page_buf.is_empty() {
            hasher.update(&page_buf);
            let step = u64::try_from(page_buf.len()).unwrap_or(u64::MAX);
            out = run_blocking_io("write export log", move || {
                out.write_all(&page_buf).map_err(|e| {
                    ClientError::new(
                        ClientErrorCode::StorageError,
                        format!("write export log: {e}"),
                    )
                })?;
                Ok(out)
            })
            .await?;
            total_bytes = total_bytes.saturating_add(step);
        }
        match page.next_cursor {
            Some(next) if Some(next.as_str()) != cursor.as_deref() => cursor = Some(next),
            _ => break,
        }
    }
    run_blocking_io("flush export log", move || {
        out.flush().map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("flush export log: {e}"),
            )
        })
    })
    .await?;
    Ok((total_bytes, hex::encode(hasher.finalize())))
}

/// Exports content of `space` beneath `options.source_path` (default `/`) into `dest_dir`
/// alongside a versioned SHA-256 `manifest.json`.
#[cfg(not(target_arch = "wasm32"))]
pub async fn export_space_to_directory(
    fabric: &Arc<dyn FabricDataPlane>,
    space: SpaceId,
    dest_dir: &Path,
    options: &SpaceExportOptions,
) -> Result<SpaceExportManifest, ClientError> {
    let source_root = match options
        .source_path
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(raw) => {
            FsPath::parse(raw).map_err(|e| ClientError::from_fs("export source root", &e))?
        }
        None => FsPath::root(),
    };
    let mut excluded_names: BTreeSet<String> = options
        .exclude_dir_names
        .iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();
    for &kernel_dir in ALWAYS_EXCLUDED_KERNEL_DIRS {
        excluded_names.insert(kernel_dir.to_ascii_lowercase());
    }
    if !options.include_private_dirs {
        for &default_dir in DEFAULT_EXCLUDED_DIR_NAMES {
            excluded_names.insert(default_dir.to_owned());
        }
    }
    for seg in source_root.segments() {
        let lower = seg.to_ascii_lowercase();
        if ALWAYS_EXCLUDED_KERNEL_DIRS
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&lower))
        {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                format!(
                    "exporting kernel-reserved directory '{}' is not permitted",
                    source_root.as_str()
                ),
            ));
        }
        if excluded_names.contains(&lower) {
            return Err(ClientError::new(
                ClientErrorCode::PermissionDenied,
                format!(
                    "exporting excluded directory '{}' is not permitted",
                    source_root.as_str()
                ),
            ));
        }
    }

    let dest_dir_owned = dest_dir.to_path_buf();
    run_blocking_io("create export dir", move || {
        fs::create_dir_all(&dest_dir_owned).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("create export dir: {e}"),
            )
        })
    })
    .await?;
    let backend = SpaceFsBackend::for_space(Arc::clone(fabric), space);

    let mut entries = Vec::new();
    let mut stack: Vec<(FsPath, String, usize)> = vec![(source_root.clone(), String::new(), 0)];
    let mut excluded_recorded = BTreeSet::new();
    for name in &excluded_names {
        let prefix = if source_root.is_root() {
            format!("/{name}")
        } else {
            format!("{}/{name}", source_root.as_str())
        };
        excluded_recorded.insert(prefix);
    }

    while let Some((dir_fs, rel_prefix, depth)) = stack.pop() {
        if depth > MAX_EXPORT_DEPTH {
            return Err(ClientError::invalid_input(
                "space directory depth exceeded export safety limit",
            ));
        }
        let mut children = backend
            .readdir(&dir_fs)
            .await
            .map_err(|e| ClientError::from_fs("export readdir", &e))?;
        children.sort_by(|a, b| a.name.cmp(&b.name));

        for child in children {
            let child_name = child.name.as_str();
            let child_fs = dir_fs
                .join_segment(child_name)
                .map_err(|e| ClientError::from_fs("export child path", &e))?;
            let child_rel = if rel_prefix.is_empty() {
                child_name.to_owned()
            } else {
                format!("{rel_prefix}/{child_name}")
            };

            match child.kind {
                FsNodeKind::Directory => {
                    if excluded_names.contains(&child_name.to_ascii_lowercase()) {
                        excluded_recorded.insert(child_fs.as_str().to_owned());
                        continue;
                    }
                    stack.push((child_fs, child_rel, depth + 1));
                }
                FsNodeKind::File => {
                    if is_excluded_secret_file(child_name) {
                        excluded_recorded.insert(child_fs.as_str().to_owned());
                        continue;
                    }
                    let export_rel = format!("files/{child_rel}");
                    let dest_file = resolve_safe_export_path(dest_dir, &export_rel)?;
                    let (size_bytes, sha256) =
                        export_regular_file(&backend, &child_fs, &dest_file).await?;
                    entries.push(SpaceExportEntry {
                        path: export_rel,
                        source_fs_path: child_fs.as_str().to_owned(),
                        kind: SpaceExportEntryKind::File,
                        size_bytes,
                        sha256,
                    });
                }
                FsNodeKind::AppendLog => {
                    let export_rel = format!("logs/{child_rel}.jsonl");
                    let dest_file = resolve_safe_export_path(dest_dir, &export_rel)?;
                    let (size_bytes, sha256) =
                        export_append_log(&backend, &child_fs, &dest_file).await?;
                    entries.push(SpaceExportEntry {
                        path: export_rel,
                        source_fs_path: child_fs.as_str().to_owned(),
                        kind: SpaceExportEntryKind::AppendLog,
                        size_bytes,
                        sha256,
                    });
                }
            }
        }
    }

    entries.sort_by(|a, b| a.path.cmp(&b.path));
    let manifest = SpaceExportManifest {
        schema_version: SPACE_EXPORT_SCHEMA_VERSION,
        space_hex: hex::encode(space.as_bytes()),
        exported_at_ms: now_wall_ms(),
        excluded_paths: excluded_recorded.into_iter().collect(),
        entries,
    };

    let manifest_bytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| ClientError::internal(format!("serialize export manifest: {e}")))?;
    let manifest_path = dest_dir.join("manifest.json");
    run_blocking_io("write export manifest", move || {
        let mut mf = File::create(&manifest_path).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("create manifest.json: {e}"),
            )
        })?;
        mf.write_all(&manifest_bytes).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("write manifest.json: {e}"),
            )
        })?;
        mf.flush().map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("flush manifest.json: {e}"),
            )
        })
    })
    .await?;

    Ok(manifest)
}

/// Independently verifies an exported Space directory on a clean device without requiring
/// any Space keys, account store, or network access.
#[cfg(not(target_arch = "wasm32"))]
pub fn verify_space_export_directory(
    export_dir: &Path,
) -> Result<SpaceExportManifest, ClientError> {
    let manifest_bytes = fs::read(export_dir.join("manifest.json")).map_err(|e| {
        ClientError::new(
            ClientErrorCode::NotFound,
            format!("read export manifest.json: {e}"),
        )
    })?;
    let manifest = SpaceExportManifest::from_json_bytes(&manifest_bytes)?;
    let mut buf = vec![0_u8; 64 * 1024];

    for entry in &manifest.entries {
        let full_path = resolve_safe_export_path(export_dir, &entry.path)?;
        let mut f = File::open(&full_path).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageCorrupt,
                format!("missing exported file '{}': {e}", entry.path),
            )
        })?;
        let mut hasher = Sha256::new();
        let mut read_total: u64 = 0;
        loop {
            let n = f.read(&mut buf).map_err(|e| {
                ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("read exported file '{}': {e}", entry.path),
                )
            })?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            read_total = read_total.saturating_add(n as u64);
        }
        if read_total != entry.size_bytes {
            return Err(ClientError::new(
                ClientErrorCode::StorageCorrupt,
                format!(
                    "export size mismatch for '{}': expected {} bytes, got {read_total}",
                    entry.path, entry.size_bytes
                ),
            ));
        }
        let actual_sha = hex::encode(hasher.finalize());
        if actual_sha != entry.sha256 {
            return Err(ClientError::new(
                ClientErrorCode::StorageCorrupt,
                format!(
                    "export sha256 mismatch for '{}': expected {}, got {actual_sha}",
                    entry.path, entry.sha256
                ),
            ));
        }
    }
    Ok(manifest)
}

/// Host entrypoint exporting a Space's content into a target host directory.
pub async fn export_space_content(
    node_id: u64,
    space_hex: String,
    dest_dir: String,
    source_path: Option<String>,
    exclude_dir_names: Vec<String>,
) -> Result<SpaceExportManifest, ClientError> {
    run_on_runtime(async move {
        #[cfg(target_arch = "wasm32")]
        {
            let _ = (node_id, space_hex, dest_dir, source_path, exclude_dir_names);
            Err(ClientError::new(
                ClientErrorCode::Unsupported,
                "directory export is only available on native hosts",
            ))
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let fabric: Arc<dyn FabricDataPlane> = get_node(node_id)?;
            let raw = hex::decode(space_hex.trim()).map_err(|_| {
                ClientError::invalid_input("space_hex must be 32 bytes (64 hex chars)")
            })?;
            let bytes: [u8; 32] = raw.try_into().map_err(|_| {
                ClientError::invalid_input("space_hex must be 32 bytes (64 hex chars)")
            })?;
            let space = SpaceId::from_bytes(bytes);
            if dest_dir.trim().is_empty() {
                return Err(ClientError::invalid_input("dest_dir must not be empty"));
            }
            let options = SpaceExportOptions {
                source_path,
                exclude_dir_names,
                include_private_dirs: false,
            };
            export_space_to_directory(&fabric, space, Path::new(dest_dir.trim()), &options).await
        }
    })
    .await
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::collections::BTreeMap;
    use std::num::NonZeroU32;

    use node_substrate::hal::{EnvPort, KeyPort, RawStorePort};
    use node_substrate::mem_hal::{
        DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore,
    };
    use node_substrate::{
        DeviceIdentity, EndpointId, LocalNode, UserControlOp, UserControlRecordV1, UserIdentity,
    };
    use peer_fabric::{FabricNode, PeerCaps, ProtocolFlags, StorageClass};
    use space_fs::{FsLogFlags, FsLogMutationOp};

    use super::*;
    use crate::SpaceOs;

    #[tokio::test]
    async fn export_space_verifies_files_and_logs_on_clean_readback_and_excludes_secrets() {
        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(71, 1_760_000_000_000));
        let user = UserIdentity::from_seed([0x71; 32]);
        let device = DeviceIdentity::from_seed(user.user_id(), [0x72; 32]);
        let ep = EndpointId::from_bytes([0x73; 32]);
        let net = hub.register_endpoint(ep);
        let store: Arc<dyn RawStorePort> = Arc::new(InMemoryRawStore::new());
        let key: Arc<dyn KeyPort> = Arc::new(InMemoryKey::from_seed([0x74; 32]));
        let local = LocalNode::boot_from_store(
            device.clone(),
            net,
            store,
            key,
            Arc::clone(&env) as Arc<dyn EnvPort>,
        )
        .await
        .expect("boot local");
        let uc = UserControlRecordV1::sign_genesis(
            &user,
            UserControlOp::AuthorizeDevice {
                device: device.device_id(),
                hpke_pubkey: device.hpke_public_key(),
            },
        );
        local.apply_user_control(uc).await.expect("auth own device");
        let fabric = FabricNode::boot(
            Arc::clone(&local),
            PeerCaps::new(
                StorageClass::Durable,
                NonZeroU32::new(48 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("boot fabric");
        let facade: Arc<dyn FabricDataPlane> = Arc::clone(&fabric) as Arc<dyn FabricDataPlane>;
        let os = SpaceOs::new(Arc::clone(&facade));
        let space = SpaceId::from_bytes([0x75; 32]);
        os.create_space(
            space.default_domain(),
            "/space",
            BTreeMap::new(),
            [0x76; 32],
        )
        .await
        .expect("create space");

        let backend = SpaceFsBackend::for_space(Arc::clone(&facade), space);
        backend
            .mkdir_with_policy(
                &FsPath::parse("/data").unwrap(),
                space_fs::FsWritePolicy::DomainEditors,
            )
            .await
            .expect("mkdir data");
        for dir in [
            "/data/docs",
            "/data/boards",
            "/data/chat",
            "/data/.config",
            "/data/.config/agent",
            "/data/.config/agent/config",
        ] {
            let p = FsPath::parse(dir).unwrap();
            if backend.stat(&p).await.is_err() {
                backend.mkdir(&p).await.expect("mkdir");
            }
        }
        backend
            .write(
                &FsPath::parse("/data/docs/notes.md").unwrap(),
                b"# Architecture Notes\nClean export test.",
            )
            .await
            .expect("write notes");
        backend
            .write(
                &FsPath::parse("/data/boards/b1.json").unwrap(),
                br#"{"schema_version":1,"objects":{"a":{"x":1}}}"#,
            )
            .await
            .expect("write board");
        // Seed sensitive secrets that MUST NEVER be exported.
        backend
            .write(
                &FsPath::parse("/data/.config/agent/config/providers.json").unwrap(),
                br#"{"apiKey":"sk-never-export-me"}"#,
            )
            .await
            .expect("write secret providers");
        backend
            .write(
                &FsPath::parse("/data/docs/backup.recovery.json").unwrap(),
                br#"{"mnemonic":"secret-words-never-export"}"#,
            )
            .await
            .expect("write recovery card");

        let chat_log = FsPath::parse("/data/chat/general.log").unwrap();
        backend
            .create_log(&chat_log, FsLogFlags::default())
            .await
            .expect("create chat log");
        let ev1 = backend
            .append_log(&chat_log, b"hello team!")
            .await
            .expect("append msg 1");
        let ev2 = backend
            .append_log(&chat_log, b"temporary secret")
            .await
            .expect("append msg 2");
        backend
            .mutate_log(
                &chat_log,
                &ev2.subkey_owner_hex,
                &ev2.subkey_nonce_hex,
                &ev2.active_record_hexes,
                FsLogMutationOp::Redact,
            )
            .await
            .expect("redact msg 2");
        assert!(!ev1.subkey_id_hex.is_empty());

        let export_dir = std::env::temp_dir().join(format!(
            "space-export-test-{}-{}",
            std::process::id(),
            now_wall_ms()
        ));
        let export_options = SpaceExportOptions {
            source_path: Some("/data".to_owned()),
            exclude_dir_names: Vec::new(),
            include_private_dirs: false,
        };
        let manifest = export_space_to_directory(&facade, space, &export_dir, &export_options)
            .await
            .expect("export space");

        assert_eq!(manifest.schema_version, SPACE_EXPORT_SCHEMA_VERSION);
        assert_eq!(manifest.entries.len(), 3);
        assert!(
            manifest
                .entries
                .iter()
                .any(|e| e.path == "files/docs/notes.md" && e.kind == SpaceExportEntryKind::File)
        );
        assert!(
            manifest
                .entries
                .iter()
                .any(|e| e.path == "files/boards/b1.json" && e.kind == SpaceExportEntryKind::File)
        );
        assert!(manifest.entries.iter().any(|e| {
            e.path == "logs/chat/general.log.jsonl" && e.kind == SpaceExportEntryKind::AppendLog
        }));

        // Independent clean-device readback & SHA-256 verification succeeds!
        let verified = verify_space_export_directory(&export_dir).expect("verify clean export");
        assert_eq!(verified, manifest);

        // Verify exported content matches and ZERO secrets exist anywhere in export_dir.
        let exported_notes = fs::read_to_string(export_dir.join("files/docs/notes.md")).unwrap();
        assert_eq!(exported_notes, "# Architecture Notes\nClean export test.");
        let exported_log =
            fs::read_to_string(export_dir.join("logs/chat/general.log.jsonl")).unwrap();
        assert!(exported_log.contains("hello team!"));
        assert!(!exported_log.contains("temporary secret"));
        assert!(!export_dir.join("files/.config").exists());
        assert!(!export_dir.join("files/docs/backup.recovery.json").exists());
        let manifest_text = fs::read_to_string(export_dir.join("manifest.json")).unwrap();
        assert!(!manifest_text.contains("sk-never-export-me"));
        assert!(!manifest_text.contains("secret-words-never-export"));

        // Tampering with 1 byte fails clean-device integrity verification!
        fs::write(export_dir.join("files/docs/notes.md"), b"tampered!").unwrap();
        let err = verify_space_export_directory(&export_dir).expect_err("tamper must fail");
        assert_eq!(err.code, ClientErrorCode::StorageCorrupt);

        // Version-too-new manifest fails closed!
        let v2_json = br#"{"schema_version":2,"space_hex":"aa","exported_at_ms":1,"excluded_paths":[],"entries":[]}"#;
        let v2_err = SpaceExportManifest::from_json_bytes(v2_json).expect_err("v2 must fail");
        assert_eq!(v2_err.code, ClientErrorCode::StorageVersionTooNew);

        let _ = fs::remove_dir_all(&export_dir);
    }
}
