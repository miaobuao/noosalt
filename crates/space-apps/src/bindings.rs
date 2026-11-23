use peer_runtime::RuntimeHandle;
use protocol_types::SpaceId;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use serde::{Deserialize, Serialize};
use space_vfs::{VfsBackend, VfsError, VfsPath};
use space_vfs_adapters::{LocalFsBackend, SpaceBackend};

use crate::manifest::validate_package_id;
use crate::personal::{
    PERSONAL_GLOBAL_BINDINGS_PATH, PERSONAL_SPACE_BINDINGS_DIR, read_personal_bindings_doc,
    ready_personal_space, write_personal_bindings_doc,
};

fn default_schema_version() -> u64 {
    1
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum BindingScope {
    Global,
    Space,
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

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub(crate) struct BindingsDoc {
    #[serde(default = "default_schema_version")]
    pub schema_version: u64,
    #[serde(default)]
    pub bindings: Vec<StoredBinding>,
}

impl Default for BindingsDoc {
    fn default() -> Self {
        Self {
            schema_version: 1,
            bindings: Vec::new(),
        }
    }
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

async fn read_local_doc<R, O>(
    local_fs: &LocalFsBackend<R, O>,
    path: &VfsPath,
) -> Result<BindingsDoc, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    match local_fs.read(path).await {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| VfsError::Backend(format!("corrupt bindings table: {e}"))),
        Err(VfsError::NotFound) => Ok(BindingsDoc::default()),
        Err(e) => Err(e),
    }
}

async fn write_local_doc<R, O>(
    local_fs: &LocalFsBackend<R, O>,
    path: &VfsPath,
    doc: &BindingsDoc,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    if let Some(parent) = path.parent() {
        local_fs.ensure_dir_all(&parent).await?;
    }
    let bytes = serde_json::to_vec(doc).map_err(|e| VfsError::Backend(e.to_string()))?;
    local_fs.write(path, &bytes).await
}

async fn read_scoped_doc<R, O>(
    runtime: &RuntimeHandle<R, O>,
    local_fs: &LocalFsBackend<R, O>,
    personal: Option<SpaceId>,
    scope: BindingScope,
    space: SpaceId,
) -> Result<BindingsDoc, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let space_hex = hex::encode(space.as_bytes());
    match personal {
        Some(personal_space) => {
            let path = match scope {
                BindingScope::Global => personal_global_bindings_path()?,
                BindingScope::Space => personal_space_bindings_path(&space_hex)?,
            };
            read_personal_bindings_doc(runtime, personal_space, &path).await
        }
        None => {
            let path = match scope {
                BindingScope::Global => local_global_bindings_path()?,
                BindingScope::Space => local_space_bindings_path(&space_hex)?,
            };
            read_local_doc(local_fs, &path).await
        }
    }
}

async fn write_scoped_doc<R, O>(
    runtime: &RuntimeHandle<R, O>,
    local_fs: &LocalFsBackend<R, O>,
    personal: Option<SpaceId>,
    scope: BindingScope,
    space: SpaceId,
    doc: &BindingsDoc,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let space_hex = hex::encode(space.as_bytes());
    match personal {
        Some(personal_space) => {
            let path = match scope {
                BindingScope::Global => personal_global_bindings_path()?,
                BindingScope::Space => personal_space_bindings_path(&space_hex)?,
            };
            write_personal_bindings_doc(runtime, personal_space, &path, doc).await
        }
        None => {
            let path = match scope {
                BindingScope::Global => local_global_bindings_path()?,
                BindingScope::Space => local_space_bindings_path(&space_hex)?,
            };
            write_local_doc(local_fs, &path, doc).await
        }
    }
}

pub fn normalize_binding_key(kind: BindingMatchKind, raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    match kind {
        BindingMatchKind::Extension => {
            if trimmed.starts_with('.') {
                trimmed
            } else {
                format!(".{trimmed}")
            }
        }
        BindingMatchKind::Contract | BindingMatchKind::MimeExact | BindingMatchKind::MimeFamily => {
            trimmed
        }
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
pub async fn set_binding<R, O>(
    runtime: &RuntimeHandle<R, O>,
    local_fs: &LocalFsBackend<R, O>,
    space: SpaceId,
    scope: BindingScope,
    match_kind: BindingMatchKind,
    key: &str,
    target_package_id: &str,
    target_source_space_hex: Option<String>,
    target_unit_id: Option<String>,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let norm_key = normalize_binding_key(match_kind, key);
    if norm_key.is_empty() {
        return Err(VfsError::InvalidInput(
            "binding key must not be empty".into(),
        ));
    }
    validate_package_id(target_package_id)?;
    let unit_id = target_unit_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let src_hex = target_source_space_hex
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let personal = ready_personal_space(runtime).await?;
    let mut doc = read_scoped_doc(runtime, local_fs, personal, scope, space).await?;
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
    write_scoped_doc(runtime, local_fs, personal, scope, space, &doc).await
}

pub async fn clear_binding<R, O>(
    runtime: &RuntimeHandle<R, O>,
    local_fs: &LocalFsBackend<R, O>,
    space: SpaceId,
    scope: BindingScope,
    match_kind: BindingMatchKind,
    key: &str,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let norm_key = normalize_binding_key(match_kind, key);
    let personal = ready_personal_space(runtime).await?;
    let mut doc = read_scoped_doc(runtime, local_fs, personal, scope, space).await?;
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
        write_scoped_doc(runtime, local_fs, personal, scope, space, &doc).await?;
    }
    Ok(())
}

pub async fn list_bindings<R, O>(
    runtime: &RuntimeHandle<R, O>,
    local_fs: &LocalFsBackend<R, O>,
    space: SpaceId,
) -> Result<Vec<BindingEntry>, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let personal = ready_personal_space(runtime).await?;
    let space_doc =
        read_scoped_doc(runtime, local_fs, personal, BindingScope::Space, space).await?;
    let global_doc =
        read_scoped_doc(runtime, local_fs, personal, BindingScope::Global, space).await?;
    let mut out = Vec::new();
    for a in space_doc.bindings {
        if a.removed {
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
        if a.removed {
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
    Ok(out)
}

pub fn resolve_contract_binding<'a>(
    bindings: &'a [BindingEntry],
    contract: &str,
) -> Option<&'a BindingEntry> {
    let norm = normalize_binding_key(BindingMatchKind::Contract, contract);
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

pub async fn purge_package_bindings_in_space<R, O>(
    runtime: &RuntimeHandle<R, O>,
    local_fs: &LocalFsBackend<R, O>,
    space: SpaceId,
    package_id: &str,
    source_space_hex: Option<&str>,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let personal = ready_personal_space(runtime).await?;
    let mut doc = read_scoped_doc(runtime, local_fs, personal, BindingScope::Space, space).await?;
    if mark_matching_tombstones(&mut doc, package_id, source_space_hex) {
        write_scoped_doc(
            runtime,
            local_fs,
            personal,
            BindingScope::Space,
            space,
            &doc,
        )
        .await?;
    }
    Ok(())
}

pub async fn purge_global_bindings_for_package<R, O>(
    runtime: &RuntimeHandle<R, O>,
    local_fs: &LocalFsBackend<R, O>,
    package_id: &str,
    source_space_hex: Option<&str>,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let personal = ready_personal_space(runtime).await?;
    let dummy_space = SpaceId::from_bytes([0; 32]);
    let mut doc = read_scoped_doc(
        runtime,
        local_fs,
        personal,
        BindingScope::Global,
        dummy_space,
    )
    .await?;
    if mark_matching_tombstones(&mut doc, package_id, source_space_hex) {
        write_scoped_doc(
            runtime,
            local_fs,
            personal,
            BindingScope::Global,
            dummy_space,
            &doc,
        )
        .await?;
    }
    Ok(())
}

pub(crate) async fn purge_all_space_bindings_for_package<R, O>(
    runtime: &RuntimeHandle<R, O>,
    local_fs: &LocalFsBackend<R, O>,
    package_id: &str,
    source_space_hex: Option<&str>,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let personal = ready_personal_space(runtime).await?;
    match personal {
        Some(personal_space) => {
            let dir = VfsPath::parse(PERSONAL_SPACE_BINDINGS_DIR)?;
            let backend = SpaceBackend::new(runtime.clone(), personal_space);
            let entries = match backend.readdir(&dir).await {
                Ok(entries) => entries,
                Err(VfsError::NotFound) => return Ok(()),
                Err(e) => return Err(e),
            };
            for entry in entries {
                if !entry.name.ends_with(".json") {
                    continue;
                }
                let path = dir.join_segment(&entry.name)?;
                let mut doc = read_personal_bindings_doc(runtime, personal_space, &path).await?;
                if mark_matching_tombstones(&mut doc, package_id, source_space_hex) {
                    write_personal_bindings_doc(runtime, personal_space, &path, &doc).await?;
                }
            }
        }
        None => {
            let spaces_dir = VfsPath::parse("/etc/spaces")?;
            let entries = match local_fs.readdir(&spaces_dir).await {
                Ok(entries) => entries,
                Err(VfsError::NotFound) => return Ok(()),
                Err(e) => return Err(e),
            };
            for entry in entries {
                let path = spaces_dir
                    .join_segment(&entry.name)?
                    .join_segment("bindings.json")?;
                let mut doc = read_local_doc(local_fs, &path).await?;
                if mark_matching_tombstones(&mut doc, package_id, source_space_hex) {
                    write_local_doc(local_fs, &path, &doc).await?;
                }
            }
        }
    }
    Ok(())
}
