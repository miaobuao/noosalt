use protocol_types::SpaceId;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use serde::{Deserialize, Serialize};
use space_vfs::{VfsBackend, VfsError, VfsPath};
use space_vfs_adapters::LocalFsBackend;

use crate::manifest::validate_package_id;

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
    pub target_unit_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct StoredBinding {
    match_kind: BindingMatchKind,
    key: String,
    target_package_id: String,
    #[serde(default)]
    target_unit_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct BindingsDoc {
    #[serde(default = "default_schema_version")]
    schema_version: u64,
    #[serde(default)]
    bindings: Vec<StoredBinding>,
}

impl Default for BindingsDoc {
    fn default() -> Self {
        Self {
            schema_version: 1,
            bindings: Vec::new(),
        }
    }
}

fn global_bindings_path() -> VfsPath {
    VfsPath::parse("/etc/bindings.json").expect("valid constant path")
}

fn space_bindings_dir(space: SpaceId) -> VfsPath {
    VfsPath::parse(&format!("/etc/spaces/{}", hex::encode(space.as_bytes())))
        .expect("valid space bindings dir")
}

fn space_bindings_path(space: SpaceId) -> VfsPath {
    space_bindings_dir(space)
        .join_segment("bindings.json")
        .expect("valid space bindings path")
}

async fn read_doc<R, O>(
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

async fn write_doc<R, O>(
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

pub async fn set_binding<R, O>(
    local_fs: &LocalFsBackend<R, O>,
    space: SpaceId,
    scope: BindingScope,
    match_kind: BindingMatchKind,
    key: &str,
    target_package_id: &str,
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
    let path = match scope {
        BindingScope::Global => global_bindings_path(),
        BindingScope::Space => space_bindings_path(space),
    };
    let mut doc = read_doc(local_fs, &path).await?;
    doc.bindings
        .retain(|a| !(a.match_kind == match_kind && a.key == norm_key));
    doc.bindings.push(StoredBinding {
        match_kind,
        key: norm_key,
        target_package_id: target_package_id.to_owned(),
        target_unit_id: unit_id,
    });
    write_doc(local_fs, &path, &doc).await
}

pub async fn clear_binding<R, O>(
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
    let path = match scope {
        BindingScope::Global => global_bindings_path(),
        BindingScope::Space => space_bindings_path(space),
    };
    let mut doc = read_doc(local_fs, &path).await?;
    let before = doc.bindings.len();
    doc.bindings
        .retain(|a| !(a.match_kind == match_kind && a.key == norm_key));
    if doc.bindings.len() != before {
        write_doc(local_fs, &path, &doc).await?;
    }
    Ok(())
}

pub async fn list_bindings<R, O>(
    local_fs: &LocalFsBackend<R, O>,
    space: SpaceId,
) -> Result<Vec<BindingEntry>, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let space_doc = read_doc(local_fs, &space_bindings_path(space)).await?;
    let global_doc = read_doc(local_fs, &global_bindings_path()).await?;
    let mut out = Vec::new();
    for a in space_doc.bindings {
        out.push(BindingEntry {
            scope: BindingScope::Space,
            match_kind: a.match_kind,
            key: a.key,
            target_package_id: a.target_package_id,
            target_unit_id: a.target_unit_id,
        });
    }
    for a in global_doc.bindings {
        out.push(BindingEntry {
            scope: BindingScope::Global,
            match_kind: a.match_kind,
            key: a.key,
            target_package_id: a.target_package_id,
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

pub async fn purge_package_bindings_in_space<R, O>(
    local_fs: &LocalFsBackend<R, O>,
    space: SpaceId,
    package_id: &str,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let path = space_bindings_path(space);
    let mut doc = read_doc(local_fs, &path).await?;
    let before = doc.bindings.len();
    doc.bindings.retain(|a| a.target_package_id != package_id);
    if doc.bindings.len() != before {
        write_doc(local_fs, &path, &doc).await?;
    }
    Ok(())
}

pub async fn purge_global_bindings_for_package<R, O>(
    local_fs: &LocalFsBackend<R, O>,
    package_id: &str,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let path = global_bindings_path();
    let mut doc = read_doc(local_fs, &path).await?;
    let before = doc.bindings.len();
    doc.bindings.retain(|a| a.target_package_id != package_id);
    if doc.bindings.len() != before {
        write_doc(local_fs, &path, &doc).await?;
    }
    Ok(())
}
