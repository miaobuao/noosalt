use std::sync::Arc;

use peer_fabric::{FabricFacade, SpaceId};
use serde::{Deserialize, Serialize};
use space_vfs::{VfsBackend, VfsError, VfsPath};

use super::manifest::{CONTRACT_SURFACE_WORKBENCH, validate_package_id};
use super::personal::{
    PERSONAL_GLOBAL_BINDINGS_PATH, PERSONAL_SPACE_BINDINGS_DIR, read_personal_bindings_doc,
    ready_personal_space, write_personal_bindings_doc,
};
use crate::vfs::{LocalFsBackend, SchemaVersionV1, SpaceVfsBackend};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum BindingScope {
    Global,
    Space,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BindingScopeTarget {
    Global,
    Space(SpaceId),
}

impl BindingScopeTarget {
    fn from_scope(scope: BindingScope, space: SpaceId) -> Self {
        match scope {
            BindingScope::Global => Self::Global,
            BindingScope::Space => Self::Space(space),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum BindingMatchKind {
    Contract,
    Extension,
    MimeExact,
    MimeFamily,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct BindingEntry {
    pub scope: BindingScope,
    pub match_kind: BindingMatchKind,
    pub key: String,
    pub target_package_id: String,
    #[serde(default)]
    pub target_source_space_hex: Option<String>,
    pub target_unit_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct StoredBinding {
    pub match_kind: BindingMatchKind,
    pub key: String,
    pub target_package_id: String,
    #[serde(default)]
    pub target_source_space_hex: Option<String>,
    #[serde(default)]
    pub target_unit_id: Option<String>,
    #[serde(default)]
    pub updated_at_ms: u64,
    #[serde(default)]
    pub removed: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct BindingsDoc {
    #[serde(default)]
    pub schema_version: SchemaVersionV1,
    #[serde(default)]
    pub bindings: Vec<StoredBinding>,
}

fn local_global_bindings_path() -> Result<VfsPath, VfsError> {
    VfsPath::parse("/etc/bindings.json")
}

fn local_space_bindings_path(space_hex: &str) -> Result<VfsPath, VfsError> {
    VfsPath::parse(&format!("/etc/spaces/{space_hex}/bindings.json"))
}

fn personal_global_bindings_path() -> Result<VfsPath, VfsError> {
    VfsPath::parse(PERSONAL_GLOBAL_BINDINGS_PATH)
}

fn personal_space_bindings_path(space_hex: &str) -> Result<VfsPath, VfsError> {
    VfsPath::parse(&format!("{PERSONAL_SPACE_BINDINGS_DIR}/{space_hex}.json"))
}

async fn read_local_doc(
    local_fs: &LocalFsBackend,
    path: &VfsPath,
) -> Result<BindingsDoc, VfsError> {
    match local_fs.read(path).await {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| VfsError::Backend(format!("corrupt bindings table: {e}"))),
        Err(VfsError::NotFound) => Ok(BindingsDoc::default()),
        Err(e) => Err(e),
    }
}

async fn write_local_doc(
    local_fs: &LocalFsBackend,
    path: &VfsPath,
    doc: &BindingsDoc,
) -> Result<(), VfsError> {
    if let Some(parent) = path.parent() {
        local_fs.ensure_dir_all(&parent).await?;
    }
    let bytes = serde_json::to_vec(doc).map_err(|e| VfsError::Backend(e.to_string()))?;
    local_fs.write(path, &bytes).await
}

async fn read_scoped_doc(
    fabric: &Arc<dyn FabricFacade>,
    local_fs: &LocalFsBackend,
    personal: Option<SpaceId>,
    target: BindingScopeTarget,
) -> Result<BindingsDoc, VfsError> {
    match personal {
        Some(personal_space) => {
            let path = match target {
                BindingScopeTarget::Global => personal_global_bindings_path()?,
                BindingScopeTarget::Space(space) => {
                    personal_space_bindings_path(&hex::encode(space.as_bytes()))?
                }
            };
            read_personal_bindings_doc(fabric, personal_space, &path).await
        }
        None => {
            let path = match target {
                BindingScopeTarget::Global => local_global_bindings_path()?,
                BindingScopeTarget::Space(space) => {
                    local_space_bindings_path(&hex::encode(space.as_bytes()))?
                }
            };
            read_local_doc(local_fs, &path).await
        }
    }
}

async fn write_scoped_doc(
    fabric: &Arc<dyn FabricFacade>,
    local_fs: &LocalFsBackend,
    personal: Option<SpaceId>,
    target: BindingScopeTarget,
    doc: &BindingsDoc,
) -> Result<(), VfsError> {
    match personal {
        Some(personal_space) => {
            let path = match target {
                BindingScopeTarget::Global => personal_global_bindings_path()?,
                BindingScopeTarget::Space(space) => {
                    personal_space_bindings_path(&hex::encode(space.as_bytes()))?
                }
            };
            write_personal_bindings_doc(fabric, personal_space, &path, doc).await
        }
        None => {
            let path = match target {
                BindingScopeTarget::Global => local_global_bindings_path()?,
                BindingScopeTarget::Space(space) => {
                    local_space_bindings_path(&hex::encode(space.as_bytes()))?
                }
            };
            write_local_doc(local_fs, &path, doc).await
        }
    }
}

pub fn normalize_binding_key(kind: BindingMatchKind, raw: &str) -> Result<String, VfsError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err(VfsError::InvalidInput(
            "binding key must not be empty".into(),
        ));
    }
    match kind {
        BindingMatchKind::Extension => {
            let ext = trimmed.strip_prefix('.').unwrap_or(&trimmed);
            if ext.is_empty()
                || ext.chars().all(|c| c == '.')
                || ext.contains('/')
                || ext.contains('\\')
                || ext.chars().any(char::is_whitespace)
            {
                return Err(VfsError::InvalidInput(format!(
                    "invalid extension binding key '{raw}'"
                )));
            }
            Ok(format!(".{ext}"))
        }
        BindingMatchKind::Contract | BindingMatchKind::MimeExact | BindingMatchKind::MimeFamily => {
            Ok(trimmed)
        }
    }
}

fn is_local_only_binding(match_kind: BindingMatchKind, key: &str) -> bool {
    match_kind == BindingMatchKind::Contract
        && normalize_binding_key(match_kind, key)
            .is_ok_and(|norm| norm == CONTRACT_SURFACE_WORKBENCH)
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
pub async fn set_binding(
    fabric: &Arc<dyn FabricFacade>,
    local_fs: &LocalFsBackend,
    space: SpaceId,
    scope: BindingScope,
    match_kind: BindingMatchKind,
    key: &str,
    target_package_id: &str,
    target_source_space_hex: Option<String>,
    target_unit_id: Option<String>,
) -> Result<(), VfsError> {
    let norm_key = normalize_binding_key(match_kind, key)?;
    validate_package_id(target_package_id)?;
    let unit_id = target_unit_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let src_hex = target_source_space_hex
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    // A2: Desktop surface bindings control which app receives CAP_WM; keep them strictly
    // device-local so an editable Personal Space document can never hijack the desktop surface.
    let personal = if is_local_only_binding(match_kind, &norm_key) {
        None
    } else {
        ready_personal_space(fabric).await?
    };
    let target = BindingScopeTarget::from_scope(scope, space);
    let mut doc = read_scoped_doc(fabric, local_fs, personal, target).await?;
    let prev_ts = doc
        .bindings
        .iter()
        .find(|a| a.match_kind == match_kind && a.key == norm_key)
        .map_or(0, |a| a.updated_at_ms);
    let doc_max_ts = doc
        .bindings
        .iter()
        .map(|a| a.updated_at_ms)
        .max()
        .unwrap_or(0);
    let next_ts = prev_ts.max(doc_max_ts).saturating_add(1);
    doc.bindings
        .retain(|a| !(a.match_kind == match_kind && a.key == norm_key));
    doc.bindings.push(StoredBinding {
        match_kind,
        key: norm_key,
        target_package_id: target_package_id.to_owned(),
        target_source_space_hex: src_hex,
        target_unit_id: unit_id,
        updated_at_ms: next_ts,
        removed: false,
    });
    write_scoped_doc(fabric, local_fs, personal, target, &doc).await
}

pub async fn clear_binding(
    fabric: &Arc<dyn FabricFacade>,
    local_fs: &LocalFsBackend,
    space: SpaceId,
    scope: BindingScope,
    match_kind: BindingMatchKind,
    key: &str,
) -> Result<(), VfsError> {
    let norm_key = normalize_binding_key(match_kind, key)?;
    let personal = if is_local_only_binding(match_kind, &norm_key) {
        None
    } else {
        ready_personal_space(fabric).await?
    };
    let target = BindingScopeTarget::from_scope(scope, space);
    let mut doc = read_scoped_doc(fabric, local_fs, personal, target).await?;
    let doc_max_ts = doc
        .bindings
        .iter()
        .map(|a| a.updated_at_ms)
        .max()
        .unwrap_or(0);
    let mut changed = false;
    for entry in &mut doc.bindings {
        if entry.match_kind == match_kind && entry.key == norm_key && !entry.removed {
            entry.removed = true;
            entry.updated_at_ms = doc_max_ts.max(entry.updated_at_ms).saturating_add(1);
            changed = true;
        }
    }
    if changed {
        write_scoped_doc(fabric, local_fs, personal, target, &doc).await?;
    }
    Ok(())
}

pub async fn list_bindings(
    fabric: &Arc<dyn FabricFacade>,
    local_fs: &LocalFsBackend,
    space: SpaceId,
) -> Result<Vec<BindingEntry>, VfsError> {
    let personal = ready_personal_space(fabric).await?;
    let space_doc =
        read_scoped_doc(fabric, local_fs, personal, BindingScopeTarget::Space(space)).await?;
    let global_doc =
        read_scoped_doc(fabric, local_fs, personal, BindingScopeTarget::Global).await?;
    let mut out = Vec::new();
    for a in space_doc.bindings {
        if a.removed || (personal.is_some() && is_local_only_binding(a.match_kind, &a.key)) {
            continue;
        }
        out.push(BindingEntry {
            scope: BindingScope::Space,
            match_kind: a.match_kind,
            key: a.key,
            target_package_id: a.target_package_id,
            target_source_space_hex: a.target_source_space_hex,
            target_unit_id: a.target_unit_id,
        });
    }
    for a in global_doc.bindings {
        if a.removed || (personal.is_some() && is_local_only_binding(a.match_kind, &a.key)) {
            continue;
        }
        out.push(BindingEntry {
            scope: BindingScope::Global,
            match_kind: a.match_kind,
            key: a.key,
            target_package_id: a.target_package_id,
            target_source_space_hex: a.target_source_space_hex,
            target_unit_id: a.target_unit_id,
        });
    }
    if personal.is_some() {
        let local_space_doc =
            read_scoped_doc(fabric, local_fs, None, BindingScopeTarget::Space(space)).await?;
        let local_global_doc =
            read_scoped_doc(fabric, local_fs, None, BindingScopeTarget::Global).await?;
        for a in local_space_doc.bindings {
            if a.removed || !is_local_only_binding(a.match_kind, &a.key) {
                continue;
            }
            out.push(BindingEntry {
                scope: BindingScope::Space,
                match_kind: a.match_kind,
                key: a.key,
                target_package_id: a.target_package_id,
                target_source_space_hex: a.target_source_space_hex,
                target_unit_id: a.target_unit_id,
            });
        }
        for a in local_global_doc.bindings {
            if a.removed || !is_local_only_binding(a.match_kind, &a.key) {
                continue;
            }
            out.push(BindingEntry {
                scope: BindingScope::Global,
                match_kind: a.match_kind,
                key: a.key,
                target_package_id: a.target_package_id,
                target_source_space_hex: a.target_source_space_hex,
                target_unit_id: a.target_unit_id,
            });
        }
    }
    Ok(out)
}

pub fn resolve_contract_binding<'a>(
    bindings: &'a [BindingEntry],
    contract: &str,
) -> Option<&'a BindingEntry> {
    let norm = normalize_binding_key(BindingMatchKind::Contract, contract).ok()?;
    for scope in [BindingScope::Space, BindingScope::Global] {
        if let Some(entry) = bindings.iter().find(|b| {
            b.scope == scope && b.match_kind == BindingMatchKind::Contract && b.key == norm
        }) {
            return Some(entry);
        }
    }
    None
}

fn mark_matching_tombstones(
    doc: &mut BindingsDoc,
    package_id: &str,
    source_space_hex: Option<&str>,
) -> bool {
    let doc_max_ts = doc
        .bindings
        .iter()
        .map(|a| a.updated_at_ms)
        .max()
        .unwrap_or(0);
    let mut changed = false;
    for entry in &mut doc.bindings {
        if !entry.removed
            && entry.target_package_id == package_id
            && source_space_hex
                .is_none_or(|src| entry.target_source_space_hex.as_deref() == Some(src))
        {
            entry.removed = true;
            entry.updated_at_ms = doc_max_ts.max(entry.updated_at_ms).saturating_add(1);
            changed = true;
        }
    }
    changed
}

pub async fn purge_global_bindings_for_package(
    fabric: &Arc<dyn FabricFacade>,
    local_fs: &LocalFsBackend,
    package_id: &str,
    source_space_hex: Option<&str>,
) -> Result<(), VfsError> {
    let personal = ready_personal_space(fabric).await?;
    let mut doc = read_scoped_doc(fabric, local_fs, personal, BindingScopeTarget::Global).await?;
    if mark_matching_tombstones(&mut doc, package_id, source_space_hex) {
        write_scoped_doc(fabric, local_fs, personal, BindingScopeTarget::Global, &doc).await?;
    }
    if personal.is_some() {
        let local_path = local_global_bindings_path()?;
        let mut local_doc = read_local_doc(local_fs, &local_path).await?;
        if mark_matching_tombstones(&mut local_doc, package_id, source_space_hex) {
            write_local_doc(local_fs, &local_path, &local_doc).await?;
        }
    }
    Ok(())
}

pub(crate) async fn purge_all_space_bindings_for_package(
    fabric: &Arc<dyn FabricFacade>,
    local_fs: &LocalFsBackend,
    package_id: &str,
    source_space_hex: Option<&str>,
) -> Result<(), VfsError> {
    let personal = ready_personal_space(fabric).await?;
    if let Some(personal_space) = personal {
        let dir = VfsPath::parse(PERSONAL_SPACE_BINDINGS_DIR)?;
        let backend = SpaceVfsBackend::for_space(Arc::clone(fabric), personal_space);
        match backend.readdir(&dir).await {
            Ok(entries) => {
                for entry in entries {
                    if !entry.name.as_str().ends_with(".json") {
                        continue;
                    }
                    let path = dir.join_validated_segment(&entry.name);
                    let mut doc = read_personal_bindings_doc(fabric, personal_space, &path).await?;
                    if mark_matching_tombstones(&mut doc, package_id, source_space_hex) {
                        write_personal_bindings_doc(fabric, personal_space, &path, &doc).await?;
                    }
                }
            }
            Err(VfsError::NotFound) => {}
            Err(e) => return Err(e),
        }
    }
    let spaces_dir = VfsPath::parse("/etc/spaces")?;
    let entries = match local_fs.readdir(&spaces_dir).await {
        Ok(entries) => entries,
        Err(VfsError::NotFound) => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let path = spaces_dir
            .join_validated_segment(&entry.name)
            .join_segment("bindings.json")?;
        let mut doc = read_local_doc(local_fs, &path).await?;
        if mark_matching_tombstones(&mut doc, package_id, source_space_hex) {
            write_local_doc(local_fs, &path, &doc).await?;
        }
    }
    Ok(())
}
