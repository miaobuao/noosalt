use peer_runtime::RuntimeHandle;
use protocol_types::SpaceId;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use serde::{Deserialize, Serialize};
use space_vfs::{LocalFsBackend, VfsBackend, VfsError, VfsPath};

fn default_schema_version() -> u64 {
    1
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum OpenPrefScope {
    Global,
    Space,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum OpenPrefMatchKind {
    Extension,
    MimeExact,
    MimeFamily,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OpenWithPrefEntry {
    pub scope: OpenPrefScope,
    pub match_kind: OpenPrefMatchKind,
    pub key: String,
    pub app_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct StoredPref {
    match_kind: OpenPrefMatchKind,
    key: String,
    app_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct OpenWithPrefsDoc {
    #[serde(default = "default_schema_version")]
    schema_version: u64,
    #[serde(default)]
    associations: Vec<StoredPref>,
}

impl Default for OpenWithPrefsDoc {
    fn default() -> Self {
        Self {
            schema_version: 1,
            associations: Vec::new(),
        }
    }
}

fn global_prefs_path() -> VfsPath {
    VfsPath::parse("/etc/open-with.json").expect("valid constant path")
}

fn space_prefs_dir(space: SpaceId) -> VfsPath {
    VfsPath::parse(&format!("/etc/spaces/{}", hex::encode(space.as_bytes())))
        .expect("valid space prefs dir")
}

fn space_prefs_path(space: SpaceId) -> VfsPath {
    space_prefs_dir(space)
        .join_segment("open-with.json")
        .expect("valid space prefs path")
}

async fn read_doc<R, O>(
    local_fs: &LocalFsBackend<R, O>,
    path: &VfsPath,
) -> Result<OpenWithPrefsDoc, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    match local_fs.read(path).await {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| VfsError::Backend(format!("corrupt open-with prefs: {e}"))),
        Err(VfsError::NotFound) => Ok(OpenWithPrefsDoc::default()),
        Err(e) => Err(e),
    }
}

async fn write_doc<R, O>(
    local_fs: &LocalFsBackend<R, O>,
    path: &VfsPath,
    doc: &OpenWithPrefsDoc,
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

pub fn normalize_pref_key(kind: OpenPrefMatchKind, raw: &str) -> String {
    let trimmed = raw.trim().to_ascii_lowercase();
    match kind {
        OpenPrefMatchKind::Extension => {
            if trimmed.starts_with('.') {
                trimmed
            } else {
                format!(".{trimmed}")
            }
        }
        OpenPrefMatchKind::MimeExact | OpenPrefMatchKind::MimeFamily => trimmed,
    }
}

pub async fn set_open_with_pref<R, O>(
    local_fs: &LocalFsBackend<R, O>,
    space: SpaceId,
    scope: OpenPrefScope,
    match_kind: OpenPrefMatchKind,
    key: &str,
    app_id: &str,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let norm_key = normalize_pref_key(match_kind, key);
    if norm_key.is_empty() || app_id.trim().is_empty() {
        return Err(VfsError::InvalidInput(
            "preference key and app_id must not be empty".into(),
        ));
    }
    let path = match scope {
        OpenPrefScope::Global => global_prefs_path(),
        OpenPrefScope::Space => space_prefs_path(space),
    };
    let mut doc = read_doc(local_fs, &path).await?;
    doc.associations
        .retain(|a| !(a.match_kind == match_kind && a.key == norm_key));
    doc.associations.push(StoredPref {
        match_kind,
        key: norm_key,
        app_id: app_id.to_owned(),
    });
    write_doc(local_fs, &path, &doc).await
}

pub async fn clear_open_with_pref<R, O>(
    local_fs: &LocalFsBackend<R, O>,
    space: SpaceId,
    scope: OpenPrefScope,
    match_kind: OpenPrefMatchKind,
    key: &str,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let norm_key = normalize_pref_key(match_kind, key);
    let path = match scope {
        OpenPrefScope::Global => global_prefs_path(),
        OpenPrefScope::Space => space_prefs_path(space),
    };
    let mut doc = read_doc(local_fs, &path).await?;
    let before = doc.associations.len();
    doc.associations
        .retain(|a| !(a.match_kind == match_kind && a.key == norm_key));
    if doc.associations.len() != before {
        write_doc(local_fs, &path, &doc).await?;
    }
    Ok(())
}

pub async fn list_open_with_prefs<R, O>(
    local_fs: &LocalFsBackend<R, O>,
    space: SpaceId,
) -> Result<Vec<OpenWithPrefEntry>, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let space_doc = read_doc(local_fs, &space_prefs_path(space)).await?;
    let global_doc = read_doc(local_fs, &global_prefs_path()).await?;
    let mut out = Vec::new();
    for a in space_doc.associations {
        out.push(OpenWithPrefEntry {
            scope: OpenPrefScope::Space,
            match_kind: a.match_kind,
            key: a.key,
            app_id: a.app_id,
        });
    }
    for a in global_doc.associations {
        out.push(OpenWithPrefEntry {
            scope: OpenPrefScope::Global,
            match_kind: a.match_kind,
            key: a.key,
            app_id: a.app_id,
        });
    }
    Ok(out)
}

pub async fn purge_app_prefs_in_space<R, O>(
    local_fs: &LocalFsBackend<R, O>,
    space: SpaceId,
    app_id: &str,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let path = space_prefs_path(space);
    let mut doc = read_doc(local_fs, &path).await?;
    let before = doc.associations.len();
    doc.associations.retain(|a| a.app_id != app_id);
    if doc.associations.len() != before {
        write_doc(local_fs, &path, &doc).await?;
    }
    Ok(())
}

pub async fn purge_global_prefs_if_app<R, O>(
    _runtime: &RuntimeHandle<R, O>,
    local_fs: &LocalFsBackend<R, O>,
    app_id: &str,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let path = global_prefs_path();
    let mut doc = read_doc(local_fs, &path).await?;
    let before = doc.associations.len();
    doc.associations.retain(|a| a.app_id != app_id);
    if doc.associations.len() != before {
        write_doc(local_fs, &path, &doc).await?;
    }
    Ok(())
}
