use std::collections::BTreeMap;

use peer_runtime::RuntimeHandle;
use protocol_types::SpaceId;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use serde::{Deserialize, Serialize};
use space_vfs::{VfsBackend, VfsError, VfsNodeKind, VfsPath, VfsWritePolicy};
use space_vfs_adapters::SpaceBackend;

use crate::bindings::{BindingsDoc, StoredBinding};
use crate::manifest::{AppManifest, ApprovedMount};
use crate::package::{PackageAvailabilityScope, parse_space_id_hex};

pub const PERSONAL_PKG_BOOKMARKS_PATH: &str = "/etc/noosalt/apps/bookmarks.json";
pub const PERSONAL_GLOBAL_BINDINGS_PATH: &str = "/etc/noosalt/bindings/global.json";
pub const PERSONAL_SPACE_BINDINGS_DIR: &str = "/etc/noosalt/bindings/spaces";
pub const PERSONAL_SPACE_BOOKMARKS_PATH: &str = "/etc/noosalt/spaces/bookmarks.json";
pub const PERSONAL_AGENT_DIR: &str = "/agent";

fn default_schema_version() -> u64 {
    1
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersonalPackageBookmark {
    pub app_id: String,
    pub source_space_hex: String,
    pub source_path: String,
    #[serde(default)]
    pub availability: PackageAvailabilityScope,
    #[serde(default)]
    pub enabled_spaces: Vec<String>,
    pub installed_hash_hex: String,
    pub installed_at_ms: u64,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default)]
    pub removed: bool,
    #[serde(default)]
    pub approved_mounts: Vec<ApprovedMount>,
    #[serde(default)]
    pub space_approved_mounts: BTreeMap<String, Vec<ApprovedMount>>,
    #[serde(default)]
    pub approved_capabilities: Vec<String>,
    pub manifest: AppManifest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_meta_fingerprint: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct PersonalPackageBookmarksDoc {
    #[serde(default = "default_schema_version")]
    pub schema_version: u64,
    #[serde(default)]
    pub packages: Vec<PersonalPackageBookmark>,
}

impl Default for PersonalPackageBookmarksDoc {
    fn default() -> Self {
        Self {
            schema_version: 1,
            packages: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PersonalSpaceBookmark {
    pub space_hex: String,
    pub name_hint: String,
    #[serde(default)]
    pub updated_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct PersonalSpaceBookmarksDoc {
    #[serde(default = "default_schema_version")]
    schema_version: u64,
    #[serde(default)]
    spaces: Vec<PersonalSpaceBookmark>,
}

impl Default for PersonalSpaceBookmarksDoc {
    fn default() -> Self {
        Self {
            schema_version: 1,
            spaces: Vec::new(),
        }
    }
}

pub async fn ready_personal_space<R, O>(
    runtime: &RuntimeHandle<R, O>,
) -> Result<Option<SpaceId>, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let Ok(status) = runtime.status() else {
        return Ok(None);
    };
    let Some(subject) = status.subject else {
        return Ok(None);
    };
    let personal = SpaceId::personal(subject.user);
    let spaces = match runtime.list_spaces_committed().await {
        Ok(spaces) => spaces,
        Err(_) => return Ok(None),
    };
    Ok(spaces
        .into_iter()
        .any(|s| s.space == personal && s.crypto_ready)
        .then_some(personal))
}

/// Ensure a user-visible directory chain exists inside Personal Space (`$HOME`).
pub async fn ensure_personal_dir_all<R, O>(
    runtime: &RuntimeHandle<R, O>,
    personal: SpaceId,
    dir: &VfsPath,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let backend = SpaceBackend::new(runtime.clone(), personal);
    let mut cur = VfsPath::root();
    for seg in dir.segments() {
        cur = cur.join_segment(seg)?;
        match backend.stat(&cur).await {
            Ok(st) => {
                if st.kind != VfsNodeKind::Directory {
                    return Err(VfsError::NotADirectory);
                }
            }
            Err(VfsError::NotFound) => {
                backend.mkdir(&cur).await?;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn ensure_managers_only_dir_chain<R, O>(
    backend: &SpaceBackend<R, O>,
    dir: &VfsPath,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let mut cur = VfsPath::root();
    for seg in dir.segments() {
        cur = cur.join_segment(seg)?;
        match backend.stat(&cur).await {
            Ok(st) => {
                if st.kind != VfsNodeKind::Directory {
                    return Err(VfsError::NotADirectory);
                }
                if st.write_policy != Some(VfsWritePolicy::ManagersOnly) {
                    return Err(VfsError::PermissionDenied);
                }
            }
            Err(VfsError::NotFound) => {
                backend
                    .mkdir_with_policy(&cur, VfsWritePolicy::ManagersOnly)
                    .await?;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub(crate) async fn read_personal_tips<R, O>(
    runtime: &RuntimeHandle<R, O>,
    personal: SpaceId,
    path: &VfsPath,
) -> Result<Option<(Vec<String>, Vec<Vec<u8>>)>, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let backend = SpaceBackend::new(runtime.clone(), personal);
    let (target, kind, _) = match backend.resolve_resource_ref(path).await {
        Ok(resolved) => resolved,
        Err(VfsError::NotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    if kind == VfsNodeKind::Directory {
        return Err(VfsError::IsADirectory);
    }
    let tips = runtime
        .list_file_tips_committed(target)
        .await
        .map_err(space_vfs_adapters::map_runtime_err)?;
    if tips.is_empty() {
        let bytes = backend.read(path).await?;
        return Ok(Some((Vec::new(), vec![bytes])));
    }
    let mut tip_hexes = Vec::with_capacity(tips.len());
    let mut blobs = Vec::with_capacity(tips.len());
    for tip in tips {
        tip_hexes.push(hex::encode(tip.fact_id().object_id().as_bytes()));
        let read = runtime
            .read_file_version_committed(target, tip)
            .await
            .map_err(space_vfs_adapters::map_runtime_err)?;
        blobs.push(read.bytes);
    }
    Ok(Some((tip_hexes, blobs)))
}

pub(crate) async fn write_personal_bytes<R, O>(
    runtime: &RuntimeHandle<R, O>,
    personal: SpaceId,
    path: &VfsPath,
    bytes: &[u8],
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let backend = SpaceBackend::new(runtime.clone(), personal);
    if let Some(parent) = path.parent()
        && !parent.is_root()
    {
        ensure_managers_only_dir_chain(&backend, &parent).await?;
    }
    match read_personal_tips(runtime, personal, path).await? {
        Some((tip_hexes, _)) if tip_hexes.len() > 1 => {
            let _ = backend.merge_write(path, &tip_hexes, bytes).await?;
        }
        Some(_) | None => {
            let _ = backend
                .write_with_policy(path, bytes, VfsWritePolicy::ManagersOnly)
                .await?;
        }
    }
    Ok(())
}

fn pkg_bookmark_rank(b: &PersonalPackageBookmark) -> (u64, u64, u8, &str, &str, bool) {
    (
        b.updated_at_ms,
        b.installed_at_ms,
        u8::from(b.removed),
        b.installed_hash_hex.as_str(),
        b.source_path.as_str(),
        b.source_meta_fingerprint.is_some(),
    )
}

fn merge_package_bookmarks(blobs: Vec<Vec<u8>>) -> Result<PersonalPackageBookmarksDoc, VfsError> {
    let mut merged: BTreeMap<(String, String), PersonalPackageBookmark> = BTreeMap::new();
    for blob in blobs {
        if blob.is_empty() {
            continue;
        }
        let doc: PersonalPackageBookmarksDoc = serde_json::from_slice(&blob)
            .map_err(|e| VfsError::Backend(format!("corrupt personal package bookmarks: {e}")))?;
        for bm in doc.packages {
            let key = (bm.source_space_hex.clone(), bm.app_id.clone());
            match merged.get(&key) {
                Some(cur) if pkg_bookmark_rank(cur) >= pkg_bookmark_rank(&bm) => {}
                _ => {
                    merged.insert(key, bm);
                }
            }
        }
    }
    Ok(PersonalPackageBookmarksDoc {
        schema_version: 1,
        packages: merged.into_values().collect(),
    })
}

fn binding_rank(b: &StoredBinding) -> (u64, u8, &str, Option<&str>, Option<&str>) {
    (
        b.updated_at_ms,
        u8::from(b.removed),
        b.target_package_id.as_str(),
        b.target_source_space_hex.as_deref(),
        b.target_unit_id.as_deref(),
    )
}

pub(crate) fn merge_bindings_docs(blobs: Vec<Vec<u8>>) -> Result<BindingsDoc, VfsError> {
    let mut merged: BTreeMap<(crate::bindings::BindingMatchKind, String), StoredBinding> =
        BTreeMap::new();
    for blob in blobs {
        if blob.is_empty() {
            continue;
        }
        let doc: BindingsDoc = serde_json::from_slice(&blob)
            .map_err(|e| VfsError::Backend(format!("corrupt personal bindings table: {e}")))?;
        for b in doc.bindings {
            let key = (b.match_kind, b.key.clone());
            match merged.get(&key) {
                Some(cur) if binding_rank(cur) >= binding_rank(&b) => {}
                _ => {
                    merged.insert(key, b);
                }
            }
        }
    }
    Ok(BindingsDoc {
        schema_version: 1,
        bindings: merged.into_values().collect(),
    })
}

fn space_bookmark_rank(b: &PersonalSpaceBookmark) -> (u64, &str) {
    (b.updated_at_ms, b.name_hint.as_str())
}

fn merge_space_bookmarks(blobs: Vec<Vec<u8>>) -> Result<PersonalSpaceBookmarksDoc, VfsError> {
    let mut merged: BTreeMap<String, PersonalSpaceBookmark> = BTreeMap::new();
    for blob in blobs {
        if blob.is_empty() {
            continue;
        }
        let doc: PersonalSpaceBookmarksDoc = serde_json::from_slice(&blob)
            .map_err(|e| VfsError::Backend(format!("corrupt personal space bookmarks: {e}")))?;
        for sb in doc.spaces {
            let key = sb.space_hex.clone();
            match merged.get(&key) {
                Some(cur) if space_bookmark_rank(cur) >= space_bookmark_rank(&sb) => {}
                _ => {
                    merged.insert(key, sb);
                }
            }
        }
    }
    Ok(PersonalSpaceBookmarksDoc {
        schema_version: 1,
        spaces: merged.into_values().collect(),
    })
}

pub(crate) async fn load_personal_package_bookmarks<R, O>(
    runtime: &RuntimeHandle<R, O>,
    personal: SpaceId,
) -> Result<PersonalPackageBookmarksDoc, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let path = VfsPath::parse(PERSONAL_PKG_BOOKMARKS_PATH)?;
    let Some((_, blobs)) = read_personal_tips(runtime, personal, &path).await? else {
        return Ok(PersonalPackageBookmarksDoc::default());
    };
    merge_package_bookmarks(blobs)
}

pub(crate) async fn upsert_personal_package_bookmark<R, O>(
    runtime: &RuntimeHandle<R, O>,
    personal: SpaceId,
    mut bookmark: PersonalPackageBookmark,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let path = VfsPath::parse(PERSONAL_PKG_BOOKMARKS_PATH)?;
    let mut doc = load_personal_package_bookmarks(runtime, personal).await?;
    let prev_ts = doc
        .packages
        .iter()
        .find(|p| p.source_space_hex == bookmark.source_space_hex && p.app_id == bookmark.app_id)
        .map_or(0, |p| p.updated_at_ms);
    let doc_max_ts = doc
        .packages
        .iter()
        .map(|p| p.updated_at_ms)
        .max()
        .unwrap_or(0);
    bookmark.updated_at_ms = bookmark
        .updated_at_ms
        .max(prev_ts.saturating_add(1))
        .max(doc_max_ts.saturating_add(1));
    bookmark.removed = false;
    doc.packages.retain(|p| {
        !(p.source_space_hex == bookmark.source_space_hex && p.app_id == bookmark.app_id)
    });
    doc.packages.push(bookmark);
    doc.packages
        .sort_by(|a, b| (&a.source_space_hex, &a.app_id).cmp(&(&b.source_space_hex, &b.app_id)));
    let bytes = serde_json::to_vec(&doc).map_err(|e| VfsError::Backend(e.to_string()))?;
    write_personal_bytes(runtime, personal, &path, &bytes).await
}

pub(crate) async fn tombstone_personal_package_bookmark<R, O>(
    runtime: &RuntimeHandle<R, O>,
    personal: SpaceId,
    source_space_hex: &str,
    app_id: &str,
    updated_at_ms: u64,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let path = VfsPath::parse(PERSONAL_PKG_BOOKMARKS_PATH)?;
    let mut doc = load_personal_package_bookmarks(runtime, personal).await?;
    let Some(existing) = doc
        .packages
        .iter_mut()
        .find(|p| p.source_space_hex == source_space_hex && p.app_id == app_id)
    else {
        return Ok(());
    };
    existing.removed = true;
    existing.updated_at_ms = updated_at_ms.max(existing.updated_at_ms.saturating_add(1));
    let bytes = serde_json::to_vec(&doc).map_err(|e| VfsError::Backend(e.to_string()))?;
    write_personal_bytes(runtime, personal, &path, &bytes).await
}

pub(crate) async fn read_personal_bindings_doc<R, O>(
    runtime: &RuntimeHandle<R, O>,
    personal: SpaceId,
    path: &VfsPath,
) -> Result<BindingsDoc, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let Some((_, blobs)) = read_personal_tips(runtime, personal, path).await? else {
        return Ok(BindingsDoc::default());
    };
    merge_bindings_docs(blobs)
}

pub(crate) async fn write_personal_bindings_doc<R, O>(
    runtime: &RuntimeHandle<R, O>,
    personal: SpaceId,
    path: &VfsPath,
    doc: &BindingsDoc,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let mut sorted = doc.clone();
    sorted
        .bindings
        .sort_by(|a, b| (&a.match_kind, &a.key).cmp(&(&b.match_kind, &b.key)));
    let bytes = serde_json::to_vec(&sorted).map_err(|e| VfsError::Backend(e.to_string()))?;
    write_personal_bytes(runtime, personal, path, &bytes).await
}

pub async fn record_space_bookmark<R, O>(
    runtime: &RuntimeHandle<R, O>,
    space: SpaceId,
    name_hint: &str,
    updated_at_ms: u64,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let Some(personal) = ready_personal_space(runtime).await? else {
        return Ok(());
    };
    let path = VfsPath::parse(PERSONAL_SPACE_BOOKMARKS_PATH)?;
    let mut doc = match read_personal_tips(runtime, personal, &path).await? {
        Some((_, blobs)) => merge_space_bookmarks(blobs)?,
        None => PersonalSpaceBookmarksDoc::default(),
    };
    let space_hex = hex::encode(space.as_bytes());
    let prev = doc
        .spaces
        .iter()
        .find(|s| s.space_hex == space_hex)
        .cloned();
    if let Some(ref existing) = prev
        && existing.name_hint == name_hint
    {
        return Ok(());
    }
    let next_ts = updated_at_ms.max(
        prev.as_ref()
            .map_or(0, |s| s.updated_at_ms.saturating_add(1)),
    );
    doc.spaces.retain(|s| s.space_hex != space_hex);
    doc.spaces.push(PersonalSpaceBookmark {
        space_hex,
        name_hint: name_hint.to_owned(),
        updated_at_ms: next_ts,
    });
    doc.spaces.sort_by(|a, b| a.space_hex.cmp(&b.space_hex));
    let bytes = serde_json::to_vec(&doc).map_err(|e| VfsError::Backend(e.to_string()))?;
    write_personal_bytes(runtime, personal, &path, &bytes).await
}

pub async fn list_space_bookmarks<R, O>(
    runtime: &RuntimeHandle<R, O>,
) -> Result<Vec<PersonalSpaceBookmark>, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let Some(personal) = ready_personal_space(runtime).await? else {
        return Ok(Vec::new());
    };
    let path = VfsPath::parse(PERSONAL_SPACE_BOOKMARKS_PATH)?;
    let Some((_, blobs)) = read_personal_tips(runtime, personal, &path).await? else {
        return Ok(Vec::new());
    };
    let mut doc = merge_space_bookmarks(blobs)?;
    // Validate each entry space_hex is valid 32-byte hex.
    doc.spaces
        .retain(|s| parse_space_id_hex(&s.space_hex).is_ok());
    Ok(doc.spaces)
}
