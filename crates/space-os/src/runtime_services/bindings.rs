use std::sync::Arc;

use peer_fabric::SpaceId;
use serde::{Deserialize, Serialize};
use space_fs::{FsBackend, FsError, FsPath};
use tokio::sync::Mutex;

use super::manifest::{CONTRACT_SURFACE_FILES, CONTRACT_SURFACE_WM, validate_package_id};
use crate::fs::LocalFsBackend;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum BindingScope {
    #[serde(alias = "global")]
    Global,
    #[serde(alias = "space")]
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

    fn local_path(self) -> Result<FsPath, FsError> {
        match self {
            Self::Global => FsPath::parse("/etc/bindings.json"),
            Self::Space(space) => {
                let space_hex = hex::encode(space.as_bytes());
                FsPath::parse(&format!("/etc/spaces/{space_hex}/bindings.json"))
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum BindingMatchKind {
    #[serde(alias = "contract")]
    Contract,
    #[serde(alias = "extension")]
    Extension,
    #[serde(alias = "mimeExact")]
    MimeExact,
    #[serde(alias = "mimeFamily")]
    MimeFamily,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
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
struct StoredBinding {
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
struct BindingsDoc {
    #[serde(default)]
    pub bindings: Vec<StoredBinding>,
}

async fn read_local_doc(local_fs: &LocalFsBackend, path: &FsPath) -> Result<BindingsDoc, FsError> {
    local_fs
        .read_versioned_json(path, "corrupt bindings table")
        .await
}

async fn write_local_doc(
    local_fs: &LocalFsBackend,
    path: &FsPath,
    doc: &BindingsDoc,
) -> Result<(), FsError> {
    local_fs.write_versioned_json(path, doc).await
}

pub fn normalize_binding_key(kind: BindingMatchKind, raw: &str) -> Result<String, FsError> {
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return Err(FsError::InvalidInput(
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
                return Err(FsError::InvalidInput(format!(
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

/// Returns `true` for privileged system-surface contracts whose device-local binding cannot be
/// mutated by ordinary user-space `bindings.set` / `bindings.clear` RPCs.
pub fn is_local_only_binding(match_kind: BindingMatchKind, key: &str) -> bool {
    match_kind == BindingMatchKind::Contract
        && normalize_binding_key(match_kind, key)
            .is_ok_and(|norm| norm == CONTRACT_SURFACE_WM || norm == CONTRACT_SURFACE_FILES)
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
pub async fn set_binding(
    local_fs: &LocalFsBackend,
    space: SpaceId,
    scope: BindingScope,
    match_kind: BindingMatchKind,
    key: &str,
    target_package_id: &str,
    target_source_space_hex: Option<String>,
    target_unit_id: Option<String>,
) -> Result<(), FsError> {
    let norm_key = normalize_binding_key(match_kind, key)?;
    validate_package_id(target_package_id)?;
    let unit_id = target_unit_id
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let src_hex = target_source_space_hex
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let path = BindingScopeTarget::from_scope(scope, space).local_path()?;
    let mut doc = read_local_doc(local_fs, &path).await?;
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
    write_local_doc(local_fs, &path, &doc).await
}

pub async fn clear_binding(
    local_fs: &LocalFsBackend,
    space: SpaceId,
    scope: BindingScope,
    match_kind: BindingMatchKind,
    key: &str,
) -> Result<(), FsError> {
    let norm_key = normalize_binding_key(match_kind, key)?;
    let path = BindingScopeTarget::from_scope(scope, space).local_path()?;
    let mut doc = read_local_doc(local_fs, &path).await?;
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
        write_local_doc(local_fs, &path, &doc).await?;
    }
    Ok(())
}

pub async fn list_bindings(
    local_fs: &LocalFsBackend,
    space: SpaceId,
) -> Result<Vec<BindingEntry>, FsError> {
    let space_doc =
        read_local_doc(local_fs, &BindingScopeTarget::Space(space).local_path()?).await?;
    let global_doc = read_local_doc(local_fs, &BindingScopeTarget::Global.local_path()?).await?;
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
    local_fs: &LocalFsBackend,
    package_id: &str,
    source_space_hex: Option<&str>,
) -> Result<(), FsError> {
    let local_path = BindingScopeTarget::Global.local_path()?;
    let mut local_doc = read_local_doc(local_fs, &local_path).await?;
    if mark_matching_tombstones(&mut local_doc, package_id, source_space_hex) {
        write_local_doc(local_fs, &local_path, &local_doc).await?;
    }
    Ok(())
}

/// Lock-owning store encapsulating `/etc/bindings.json` and per-Space `/etc/spaces/<hex>/bindings.json`.
pub(crate) struct BindingsStore {
    local_fs: Arc<LocalFsBackend>,
    io_lock: Mutex<()>,
}

impl BindingsStore {
    pub(crate) fn new(local_fs: Arc<LocalFsBackend>) -> Self {
        Self {
            local_fs,
            io_lock: Mutex::new(()),
        }
    }

    pub(crate) async fn list_bindings(&self, space: SpaceId) -> Result<Vec<BindingEntry>, FsError> {
        let _lock = self.io_lock.lock().await;
        list_bindings(&self.local_fs, space).await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit API/protocol parameters match bridge or workflow call contract"
    )]
    pub(crate) async fn set_binding(
        &self,
        space: SpaceId,
        scope: BindingScope,
        match_kind: BindingMatchKind,
        key: &str,
        target_package_id: &str,
        target_source_space_hex: Option<String>,
        target_unit_id: Option<String>,
    ) -> Result<(), FsError> {
        let _lock = self.io_lock.lock().await;
        set_binding(
            &self.local_fs,
            space,
            scope,
            match_kind,
            key,
            target_package_id,
            target_source_space_hex,
            target_unit_id,
        )
        .await
    }

    pub(crate) async fn clear_binding(
        &self,
        space: SpaceId,
        scope: BindingScope,
        match_kind: BindingMatchKind,
        key: &str,
    ) -> Result<(), FsError> {
        let _lock = self.io_lock.lock().await;
        clear_binding(&self.local_fs, space, scope, match_kind, key).await
    }

    pub(crate) async fn purge_global_bindings_for_package(
        &self,
        package_id: &str,
        source_space_hex: Option<&str>,
    ) -> Result<(), FsError> {
        let _lock = self.io_lock.lock().await;
        purge_global_bindings_for_package(&self.local_fs, package_id, source_space_hex).await
    }

    pub(crate) async fn purge_all_space_bindings_for_package(
        &self,
        package_id: &str,
        source_space_hex: Option<&str>,
    ) -> Result<(), FsError> {
        let _lock = self.io_lock.lock().await;
        purge_all_space_bindings_for_package(&self.local_fs, package_id, source_space_hex).await
    }
}

pub(crate) async fn purge_all_space_bindings_for_package(
    local_fs: &LocalFsBackend,
    package_id: &str,
    source_space_hex: Option<&str>,
) -> Result<(), FsError> {
    let spaces_dir = FsPath::parse("/etc/spaces")?;
    let entries = match local_fs.readdir(&spaces_dir).await {
        Ok(entries) => entries,
        Err(FsError::NotFound) => return Ok(()),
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
