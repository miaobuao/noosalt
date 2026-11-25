use std::collections::BTreeMap;
use std::sync::Arc;

use peer_fabric::{FabricFacade, SpaceId};
use serde::{Deserialize, Serialize};
use space_vfs::{VfsBackend, VfsError, VfsNodeKind, VfsPath, VfsWritePolicy};

use super::bindings::{BindingsDoc, StoredBinding};
use super::manifest::{AppManifest, ApprovedMount};
use super::package::{PackageAvailabilityScope, parse_space_id_hex};
use crate::vfs::SpaceVfsBackend;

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

pub async fn ready_personal_space(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<Option<SpaceId>, VfsError> {
    let Ok(status) = fabric.status().await else {
        return Ok(None);
    };
    let Some(user) = status.user else {
        return Ok(None);
    };
    let personal = SpaceId::personal(user);
    let Ok(Some(info)) = fabric.domain_info(personal.default_domain()).await else {
        return Ok(None);
    };
    Ok((info.crypto_ready && !info.domain_roots.is_empty()).then_some(personal))
}

pub async fn ensure_personal_dir_all(
    fabric: &Arc<dyn FabricFacade>,
    personal: SpaceId,
    dir: &VfsPath,
) -> Result<(), VfsError> {
    let backend = SpaceVfsBackend::for_space(Arc::clone(fabric), personal);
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

async fn ensure_managers_only_dir_chain(
    backend: &SpaceVfsBackend,
    dir: &VfsPath,
) -> Result<(), VfsError> {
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

pub(crate) async fn read_personal_tips(
    fabric: &Arc<dyn FabricFacade>,
    personal: SpaceId,
    path: &VfsPath,
) -> Result<Option<(Vec<String>, Vec<Vec<u8>>)>, VfsError> {
    let backend = SpaceVfsBackend::for_space(Arc::clone(fabric), personal);
    let tips = match backend.read_tips(path).await {
        Ok(t) => t,
        Err(VfsError::NotFound) => return Ok(None),
        Err(e) => return Err(e),
    };
    if tips.is_empty() {
        let bytes = backend.read(path).await?;
        return Ok(Some((Vec::new(), vec![bytes])));
    }
    let mut tip_hexes = Vec::with_capacity(tips.len());
    let mut blobs = Vec::with_capacity(tips.len());
    for tip in tips {
        let bytes = backend.read_version(path, &tip.version_hex).await?;
        tip_hexes.push(tip.version_hex);
        blobs.push(bytes);
    }
    Ok(Some((tip_hexes, blobs)))
}

pub(crate) async fn write_personal_bytes(
    fabric: &Arc<dyn FabricFacade>,
    personal: SpaceId,
    path: &VfsPath,
    bytes: &[u8],
) -> Result<(), VfsError> {
    let backend = SpaceVfsBackend::for_space(Arc::clone(fabric), personal);
    if let Some(parent) = path.parent()
        && !parent.is_root()
    {
        ensure_managers_only_dir_chain(&backend, &parent).await?;
    }
    match read_personal_tips(fabric, personal, path).await? {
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
    let mut merged: BTreeMap<(super::bindings::BindingMatchKind, String), StoredBinding> =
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

pub(crate) async fn load_personal_package_bookmarks(
    fabric: &Arc<dyn FabricFacade>,
    personal: SpaceId,
) -> Result<PersonalPackageBookmarksDoc, VfsError> {
    let path = VfsPath::parse(PERSONAL_PKG_BOOKMARKS_PATH)?;
    let Some((_, blobs)) = read_personal_tips(fabric, personal, &path).await? else {
        return Ok(PersonalPackageBookmarksDoc::default());
    };
    merge_package_bookmarks(blobs)
}

pub(crate) async fn upsert_personal_package_bookmark(
    fabric: &Arc<dyn FabricFacade>,
    personal: SpaceId,
    mut bookmark: PersonalPackageBookmark,
) -> Result<(), VfsError> {
    let path = VfsPath::parse(PERSONAL_PKG_BOOKMARKS_PATH)?;
    let mut doc = load_personal_package_bookmarks(fabric, personal).await?;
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
    write_personal_bytes(fabric, personal, &path, &bytes).await
}

pub(crate) async fn tombstone_personal_package_bookmark(
    fabric: &Arc<dyn FabricFacade>,
    personal: SpaceId,
    source_space_hex: &str,
    app_id: &str,
    updated_at_ms: u64,
) -> Result<(), VfsError> {
    let path = VfsPath::parse(PERSONAL_PKG_BOOKMARKS_PATH)?;
    let mut doc = load_personal_package_bookmarks(fabric, personal).await?;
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
    write_personal_bytes(fabric, personal, &path, &bytes).await
}

pub(crate) async fn read_personal_bindings_doc(
    fabric: &Arc<dyn FabricFacade>,
    personal: SpaceId,
    path: &VfsPath,
) -> Result<BindingsDoc, VfsError> {
    let Some((_, blobs)) = read_personal_tips(fabric, personal, path).await? else {
        return Ok(BindingsDoc::default());
    };
    merge_bindings_docs(blobs)
}

pub(crate) async fn write_personal_bindings_doc(
    fabric: &Arc<dyn FabricFacade>,
    personal: SpaceId,
    path: &VfsPath,
    doc: &BindingsDoc,
) -> Result<(), VfsError> {
    let mut sorted = doc.clone();
    sorted
        .bindings
        .sort_by(|a, b| (&a.match_kind, &a.key).cmp(&(&b.match_kind, &b.key)));
    let bytes = serde_json::to_vec(&sorted).map_err(|e| VfsError::Backend(e.to_string()))?;
    write_personal_bytes(fabric, personal, path, &bytes).await
}

pub async fn record_space_bookmark(
    fabric: &Arc<dyn FabricFacade>,
    space: SpaceId,
    name_hint: &str,
    updated_at_ms: u64,
) -> Result<(), VfsError> {
    let Some(personal) = ready_personal_space(fabric).await? else {
        return Ok(());
    };
    let path = VfsPath::parse(PERSONAL_SPACE_BOOKMARKS_PATH)?;
    let mut doc = match read_personal_tips(fabric, personal, &path).await? {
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
    write_personal_bytes(fabric, personal, &path, &bytes).await
}

pub async fn list_space_bookmarks(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<Vec<PersonalSpaceBookmark>, VfsError> {
    let Some(personal) = ready_personal_space(fabric).await? else {
        return Ok(Vec::new());
    };
    let path = VfsPath::parse(PERSONAL_SPACE_BOOKMARKS_PATH)?;
    let Some((_, blobs)) = read_personal_tips(fabric, personal, &path).await? else {
        return Ok(Vec::new());
    };
    let mut doc = merge_space_bookmarks(blobs)?;
    doc.spaces
        .retain(|s| parse_space_id_hex(&s.space_hex).is_ok());
    Ok(doc.spaces)
}
