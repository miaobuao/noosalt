use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex as StdMutex};

use peer_fabric::{FabricFacade, SpaceId};
use serde::{Deserialize, Serialize};
use space_vfs::{
    MemoryBackend, ReadOnlyBackend, SubtreeBackend, VfsBackend, VfsError, VfsNodeKind, VfsPath,
    VfsSegment, VfsWritePolicy,
};

use super::manifest::{
    AppManifest, ApprovedMount, DomainKind, FileHandlerSpec, LaunchType, MAX_PACKAGE_FILES,
    MAX_PACKAGE_TOTAL_BYTES, PACKAGE_MANIFEST_FILE, PackageRef, RequestedMount, ServiceSpec,
    UnitActivation, UnitKind, build_app_sandboxed, collect_tree_entries, compute_app_tree_hash,
    is_reserved_system_package, load_safe_icon_data_url, require_valid_package_icon,
    validate_app_mount_point, validate_package_id,
};
use super::personal::{
    PersonalPackageBookmark, load_personal_package_bookmarks, ready_personal_space,
    tombstone_personal_package_bookmark, upsert_personal_package_bookmark,
};
use super::sys_tree::SysTree;
use crate::vfs::{LocalFsBackend, SchemaVersionV1, SpaceVfsBackend, ensure_app_data_dir};

const MAX_CATALOG_SOURCE_CACHE_ENTRIES: usize = 256;
const MAX_CACHED_ICON_DATA_URL_LEN: usize = 512 * 1024;

#[derive(Clone, Debug)]
pub(crate) struct SourcePackageMeta {
    pub meta_fingerprint: Option<String>,
    pub manifest: AppManifest,
    pub icon_data_url: Option<String>,
    pub tree_hash_hex: Option<String>,
}

#[derive(Default)]
pub(crate) struct CatalogSourceCache {
    entries: StdMutex<BTreeMap<(SpaceId, String), SourcePackageMeta>>,
}

impl CatalogSourceCache {
    pub fn get_if_matching(
        &self,
        space: SpaceId,
        app_id: &str,
        meta_fingerprint: &str,
    ) -> Option<SourcePackageMeta> {
        let guard = self.entries.lock().ok()?;
        let entry = guard.get(&(space, app_id.to_owned()))?;
        if entry.meta_fingerprint.as_deref() == Some(meta_fingerprint) {
            Some(entry.clone())
        } else {
            None
        }
    }

    pub fn insert(&self, space: SpaceId, app_id: &str, value: SourcePackageMeta) {
        if let Ok(mut guard) = self.entries.lock() {
            let key = (space, app_id.to_owned());
            if guard.len() >= MAX_CATALOG_SOURCE_CACHE_ENTRIES && !guard.contains_key(&key) {
                guard.clear();
            }
            guard.insert(key, value);
        }
    }

    pub fn set_tree_hash(
        &self,
        space: SpaceId,
        app_id: &str,
        meta_fingerprint: &str,
        tree_hash_hex: String,
    ) {
        if let Ok(mut guard) = self.entries.lock()
            && let Some(entry) = guard.get_mut(&(space, app_id.to_owned()))
            && entry.meta_fingerprint.as_deref() == Some(meta_fingerprint)
        {
            entry.tree_hash_hex = Some(tree_hash_hex);
        }
    }

    pub fn remove(&self, space: SpaceId, app_id: &str) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.remove(&(space, app_id.to_owned()));
        }
    }
}

pub(crate) fn parse_space_id_hex(raw: &str) -> Result<SpaceId, VfsError> {
    let trimmed = raw.trim();
    let bytes = hex::decode(trimmed)
        .map_err(|_| VfsError::InvalidInput(format!("invalid space hex '{raw}'")))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| VfsError::InvalidInput(format!("invalid space hex '{raw}'")))?;
    Ok(SpaceId::from_bytes(arr))
}

fn validate_and_clamp_approved_mounts(
    requested_mounts: &[RequestedMount],
    approved_mounts: Vec<ApprovedMount>,
) -> Result<Vec<ApprovedMount>, VfsError> {
    let mut requested_by_mp: BTreeMap<String, (VfsPath, bool)> = BTreeMap::new();
    for req in requested_mounts {
        let mp = validate_app_mount_point(&req.mount_point)?;
        let sub = VfsPath::parse(&req.space_subpath)?;
        requested_by_mp
            .entry(mp.as_str().to_owned())
            .and_modify(|(_, writable)| *writable |= req.writable)
            .or_insert((sub, req.writable));
    }

    let mut granted: BTreeMap<String, ApprovedMount> = BTreeMap::new();
    for mount in approved_mounts {
        let mp = validate_app_mount_point(&mount.mount_point)?;
        let sub = VfsPath::parse(&mount.space_subpath)?;
        if let Some((req_sub, req_writable)) = requested_by_mp.get(mp.as_str())
            && sub.strip_prefix(req_sub).is_some()
        {
            granted.insert(
                mp.as_str().to_owned(),
                ApprovedMount {
                    mount_point: mp.as_str().to_owned(),
                    space_subpath: sub.as_str().to_owned(),
                    writable: mount.writable && *req_writable,
                },
            );
        }
    }
    Ok(granted.into_values().collect())
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum PackageAvailabilityScope {
    Global,
    #[default]
    SpaceScoped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PackageInstallStatus {
    BuiltIn,
    NotInstalled,
    Installed,
    UpdateAvailable,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UnitSummary {
    pub id: String,
    pub kind: UnitKind,
    pub activation: UnitActivation,
    pub launch_type: LaunchType,
    pub exported: bool,
    pub provides: Vec<String>,
}

/// Materialization state of an installed third-party package: makes `(materialized=true, dir=None)`
/// and `(materialized=false, dir=Some(_))` unrepresentable.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PackageMaterialization {
    Unmaterialized,
    /// Versioned local staging directory under `/apps/pkg/<space>/<app_id>/` for atomic swap.
    Materialized {
        dir: VfsSegment,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstalledPackageRecord {
    #[serde(default)]
    pub schema_version: SchemaVersionV1,
    pub app_id: String,
    pub source_space_hex: String,
    pub source_path: String,
    #[serde(default)]
    pub availability: PackageAvailabilityScope,
    #[serde(default)]
    pub enabled_spaces: Vec<String>,
    pub installed_hash_hex: String,
    #[serde(default)]
    pub permission_set_hash_hex: String,
    pub installed_at_ms: u64,
    pub manifest: AppManifest,
    #[serde(default)]
    pub approved_mounts: Vec<ApprovedMount>,
    #[serde(default)]
    pub space_approved_mounts: BTreeMap<String, Vec<ApprovedMount>>,
    #[serde(default)]
    pub approved_capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub installed_source_meta_fingerprint: Option<String>,
    pub materialization: PackageMaterialization,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_icon_data_url: Option<String>,
}

impl InstalledPackageRecord {
    pub fn is_materialized(&self) -> bool {
        matches!(
            self.materialization,
            PackageMaterialization::Materialized { .. }
        )
    }

    pub fn materialized_dir(&self) -> Option<&VfsSegment> {
        match &self.materialization {
            PackageMaterialization::Materialized { dir } => Some(dir),
            PackageMaterialization::Unmaterialized => None,
        }
    }

    pub fn is_visible_in_space(&self, space_hex: &str) -> bool {
        self.availability == PackageAvailabilityScope::Global
            || self.source_space_hex == space_hex
            || self.enabled_spaces.iter().any(|s| s == space_hex)
    }

    pub fn approved_mounts_for_space(&self, target_space_hex: &str) -> Vec<ApprovedMount> {
        if target_space_hex == self.source_space_hex {
            self.approved_mounts.clone()
        } else {
            self.space_approved_mounts
                .get(target_space_hex)
                .cloned()
                .unwrap_or_default()
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
struct PackageRegistryDoc {
    #[serde(default)]
    schema_version: SchemaVersionV1,
    #[serde(default)]
    packages: Vec<InstalledPackageRecord>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageSummary {
    pub app_id: String,
    #[serde(default)]
    pub source_space_hex: Option<String>,
    pub name: String,
    pub version: String,
    pub entry: String,
    pub icon_data_url: Option<String>,
    #[serde(default)]
    pub scope: DomainKind,
    pub description: Option<String>,
    pub ui_kit: bool,
    pub launch_type: LaunchType,
    pub built_in: bool,
    #[serde(default)]
    pub availability: PackageAvailabilityScope,
    pub source_path: String,
    pub install_status: PackageInstallStatus,
    pub installed_hash_hex: Option<String>,
    pub source_hash_hex: Option<String>,
    #[serde(default)]
    pub permission_set_hash_hex: Option<String>,
    #[serde(default)]
    pub http_hosts: Vec<String>,
    pub requested_mounts: Vec<RequestedMount>,
    pub approved_mounts: Vec<ApprovedMount>,
    pub requested_capabilities: Vec<String>,
    pub approved_capabilities: Vec<String>,
    pub file_handlers: Vec<FileHandlerSpec>,
    pub services: Vec<ServiceSpec>,
    pub provides: Vec<String>,
    pub units: Vec<UnitSummary>,
}

pub(crate) struct ResolvedRunnablePackage {
    pub app_id: String,
    pub source_space: Option<SpaceId>,
    pub source_space_hex: Option<String>,
    pub built_in: bool,
    pub manifest: AppManifest,
    pub approved_mounts: Vec<ApprovedMount>,
    pub approved_capabilities: Vec<String>,
    pub tree_hash_hex: String,
    pub app_backend: Arc<dyn VfsBackend>,
}

impl ResolvedRunnablePackage {
    pub fn package_ref(&self) -> PackageRef {
        if self.built_in {
            PackageRef::built_in(self.app_id.clone())
        } else if let Some(src) = self.source_space {
            PackageRef::domain(src.default_domain(), self.app_id.clone())
        } else {
            PackageRef::built_in(self.app_id.clone())
        }
    }
}

pub(crate) struct InstalledUnitSource {
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub manifest: AppManifest,
    pub approved_mounts: Vec<ApprovedMount>,
    pub approved_capabilities: Vec<String>,
}

pub(crate) async fn list_installed_unit_sources(
    sys: &SysTree,
    local_fs: &LocalFsBackend,
    space: SpaceId,
) -> Result<Vec<InstalledUnitSource>, VfsError> {
    let space_hex = hex::encode(space.as_bytes());
    let registry = load_registry(local_fs).await?;
    let mut out = Vec::new();
    for rec in registry.packages {
        if rec.is_materialized()
            && rec.is_visible_in_space(&space_hex)
            && !is_reserved_system_package(&rec.app_id)
        {
            let approved_mounts = rec.approved_mounts_for_space(&space_hex);
            out.push(InstalledUnitSource {
                app_id: rec.app_id,
                source_space_hex: Some(rec.source_space_hex),
                manifest: rec.manifest,
                approved_mounts,
                approved_capabilities: rec.approved_capabilities,
            });
        }
    }
    let sys_backend = sys.backend();
    for app_id in discover_builtin_app_ids(sys).await? {
        let app_root = VfsPath::parse("/apps")?.join_segment(&app_id)?;
        let manifest_bytes = sys_backend
            .read(&app_root.join_segment(PACKAGE_MANIFEST_FILE)?)
            .await?;
        let manifest = AppManifest::parse_validated(&manifest_bytes, &app_id, true)?;
        let approved_mounts = manifest
            .requested_mounts
            .iter()
            .map(|m| ApprovedMount {
                mount_point: m.mount_point.clone(),
                space_subpath: m.space_subpath.clone(),
                writable: m.writable,
            })
            .collect();
        let approved_capabilities = manifest.capabilities.clone();
        out.push(InstalledUnitSource {
            app_id,
            source_space_hex: None,
            manifest,
            approved_mounts,
            approved_capabilities,
        });
    }
    Ok(out)
}

fn registry_path() -> Result<VfsPath, VfsError> {
    VfsPath::parse("/apps/registry.json")
}

fn pkg_install_root_hex(source_space_hex: &str, app_id: &str) -> Result<VfsPath, VfsError> {
    VfsPath::parse(&format!("/apps/pkg/{source_space_hex}"))?.join_segment(app_id)
}

fn pkg_materialized_root(rec: &InstalledPackageRecord) -> Result<VfsPath, VfsError> {
    let base = pkg_install_root_hex(&rec.source_space_hex, &rec.app_id)?;
    let dir = rec.materialized_dir().ok_or(VfsError::NotFound)?;
    Ok(base.join_validated_segment(dir))
}

fn intersect_approved_mounts(
    existing: &[ApprovedMount],
    incoming: &[ApprovedMount],
) -> Result<Vec<ApprovedMount>, VfsError> {
    let mut out = Vec::new();
    for inc in incoming {
        let Ok(inc_mp) = validate_app_mount_point(&inc.mount_point) else {
            continue;
        };
        let Ok(inc_sub) = VfsPath::parse(&inc.space_subpath) else {
            continue;
        };
        if let Some(ex) = existing.iter().find(|e| e.mount_point == inc_mp.as_str())
            && let Ok(ex_sub) = VfsPath::parse(&ex.space_subpath)
        {
            let narrowed = if inc_sub.strip_prefix(&ex_sub).is_some() {
                Some(inc_sub)
            } else if ex_sub.strip_prefix(&inc_sub).is_some() {
                Some(ex_sub)
            } else {
                None
            };
            if let Some(sub) = narrowed {
                out.push(ApprovedMount {
                    mount_point: inc_mp.as_str().to_owned(),
                    space_subpath: sub.as_str().to_owned(),
                    writable: ex.writable && inc.writable,
                });
            }
        }
    }
    Ok(out)
}

async fn load_registry(local_fs: &LocalFsBackend) -> Result<PackageRegistryDoc, VfsError> {
    match local_fs.read(&registry_path()?).await {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| VfsError::Backend(format!("corrupt package registry: {e}"))),
        Err(VfsError::NotFound) => Ok(PackageRegistryDoc::default()),
        Err(e) => Err(e),
    }
}

async fn save_registry(
    local_fs: &LocalFsBackend,
    doc: &PackageRegistryDoc,
) -> Result<(), VfsError> {
    local_fs.ensure_dir_all(&VfsPath::parse("/apps")?).await?;
    let bytes = serde_json::to_vec(doc).map_err(|e| VfsError::Backend(e.to_string()))?;
    local_fs.write(&registry_path()?, &bytes).await
}

fn unit_summaries(manifest: &AppManifest) -> Vec<UnitSummary> {
    manifest
        .units
        .iter()
        .map(|u| UnitSummary {
            id: u.id.clone(),
            kind: u.kind,
            activation: u.activation,
            launch_type: u.launch_type,
            exported: u.exported,
            provides: u.provides.clone(),
        })
        .collect()
}

fn manifest_http_hosts(manifest: &AppManifest) -> Vec<String> {
    manifest
        .units
        .iter()
        .flat_map(super::manifest::UnitSpec::http_hosts)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

pub(crate) async fn discover_builtin_app_ids(sys: &SysTree) -> Result<Vec<String>, VfsError> {
    let Ok(apps_dir) = VfsPath::parse("/apps") else {
        return Ok(Vec::new());
    };
    let backend = sys.backend();
    let Ok(entries) = backend.readdir(&apps_dir).await else {
        return Ok(Vec::new());
    };
    let mut ids = Vec::new();
    for entry in entries {
        if entry.kind == VfsNodeKind::Directory
            && validate_package_id(&entry.name).is_ok()
            && is_reserved_system_package(&entry.name)
        {
            let manifest_path = apps_dir
                .join_validated_segment(&entry.name)
                .join_segment(PACKAGE_MANIFEST_FILE)?;
            if backend.stat(&manifest_path).await.is_ok() {
                ids.push(entry.name.into_string());
            }
        }
    }
    Ok(ids)
}

async fn inspect_builtin_summary(sys: &SysTree, app_id: &str) -> Result<PackageSummary, VfsError> {
    let app_root = VfsPath::parse("/apps")?.join_segment(app_id)?;
    let backend = sys.backend();
    let manifest_bytes = backend
        .read(&app_root.join_segment(PACKAGE_MANIFEST_FILE)?)
        .await?;
    let manifest = AppManifest::parse_validated(&manifest_bytes, app_id, true)?;
    let icon_data_url = load_safe_icon_data_url(&**backend, &app_root, &manifest.icon).await;
    let hash_hex = sys.tree_hash_hex(app_id, &app_root).await?;
    let default_mounts: Vec<ApprovedMount> = manifest
        .requested_mounts
        .iter()
        .map(|m| ApprovedMount {
            mount_point: m.mount_point.clone(),
            space_subpath: m.space_subpath.clone(),
            writable: m.writable,
        })
        .collect();
    let perm_hash =
        manifest.compute_permission_set_hash(&hash_hex, &manifest.capabilities, &default_mounts);
    let http_hosts = manifest_http_hosts(&manifest);
    let provides = manifest.all_provides();
    let units = unit_summaries(&manifest);
    Ok(PackageSummary {
        app_id: manifest.id.clone(),
        source_space_hex: None,
        name: manifest.name,
        version: manifest.version,
        entry: manifest.entry,
        icon_data_url,
        scope: manifest.scope,
        description: manifest.description,
        ui_kit: manifest.ui_kit,
        launch_type: manifest.launch_type,
        built_in: true,
        availability: PackageAvailabilityScope::Global,
        source_path: format!("/sys/apps/{app_id}"),
        install_status: PackageInstallStatus::BuiltIn,
        installed_hash_hex: Some(hash_hex.clone()),
        source_hash_hex: Some(hash_hex),
        permission_set_hash_hex: Some(perm_hash),
        http_hosts,
        requested_mounts: manifest.requested_mounts,
        approved_mounts: default_mounts,
        requested_capabilities: manifest.capabilities.clone(),
        approved_capabilities: manifest.capabilities,
        file_handlers: manifest.file_handlers,
        services: manifest.services,
        provides,
        units,
    })
}

fn display_source_path_for_space(
    source_space_hex: &str,
    app_id: &str,
    target_space_hex: &str,
) -> String {
    if source_space_hex == target_space_hex {
        format!("/apps/{app_id}")
    } else {
        format!("/spaces/{source_space_hex}/apps/{app_id}")
    }
}

fn summary_from_installed(
    record: &InstalledPackageRecord,
    source_summary: Option<(&AppManifest, &str)>,
    icon_data_url: Option<String>,
    target_space_hex: &str,
) -> PackageSummary {
    let (latest_manifest, latest_hash, status) = match source_summary {
        Some((src_m, src_hash)) if src_hash != record.installed_hash_hex => (
            src_m.clone(),
            src_hash.to_owned(),
            PackageInstallStatus::UpdateAvailable,
        ),
        Some((_, src_hash)) => (
            record.manifest.clone(),
            src_hash.to_owned(),
            PackageInstallStatus::Installed,
        ),
        None => (
            record.manifest.clone(),
            record.installed_hash_hex.clone(),
            PackageInstallStatus::Installed,
        ),
    };

    let approved_mounts = record.approved_mounts_for_space(target_space_hex);
    let perm_hash = if !record.permission_set_hash_hex.is_empty()
        && status == PackageInstallStatus::Installed
    {
        record.permission_set_hash_hex.clone()
    } else {
        latest_manifest.compute_permission_set_hash(
            &latest_hash,
            &record.approved_capabilities,
            &approved_mounts,
        )
    };
    let http_hosts = manifest_http_hosts(&latest_manifest);
    let provides = latest_manifest.all_provides();
    let units = unit_summaries(&latest_manifest);

    PackageSummary {
        app_id: record.app_id.clone(),
        source_space_hex: Some(record.source_space_hex.clone()),
        name: latest_manifest.name,
        version: latest_manifest.version,
        entry: latest_manifest.entry,
        icon_data_url,
        scope: latest_manifest.scope,
        description: latest_manifest.description,
        ui_kit: latest_manifest.ui_kit,
        launch_type: latest_manifest.launch_type,
        built_in: false,
        availability: record.availability,
        source_path: display_source_path_for_space(
            &record.source_space_hex,
            &record.app_id,
            target_space_hex,
        ),
        install_status: status,
        installed_hash_hex: Some(record.installed_hash_hex.clone()),
        source_hash_hex: Some(latest_hash),
        permission_set_hash_hex: Some(perm_hash),
        http_hosts,
        requested_mounts: latest_manifest.requested_mounts,
        approved_mounts,
        requested_capabilities: latest_manifest.capabilities,
        approved_capabilities: record.approved_capabilities.clone(),
        file_handlers: latest_manifest.file_handlers,
        services: latest_manifest.services,
        provides,
        units,
    }
}

pub(crate) async fn verify_and_fingerprint_vfs_package(
    backend: &dyn VfsBackend,
    app_root: &VfsPath,
) -> Result<Option<String>, VfsError> {
    let apps_dir = VfsPath::parse("/apps")?;
    let apps_stat = backend.stat(&apps_dir).await?;
    if apps_stat.kind != VfsNodeKind::Directory
        || apps_stat.write_policy != Some(VfsWritePolicy::ManagersOnly)
    {
        return Err(VfsError::PermissionDenied);
    }
    let root_stat = backend.stat(app_root).await?;
    if root_stat.kind != VfsNodeKind::Directory
        || root_stat.write_policy != Some(VfsWritePolicy::ManagersOnly)
    {
        return Err(VfsError::PermissionDenied);
    }

    let mut records: Vec<(String, u8, String, String, u64)> = Vec::new();
    let mut all_files_versioned = true;
    let mut saw_file = false;
    let mut queue = vec![(app_root.clone(), String::new())];
    while let Some((dir, prefix)) = queue.pop() {
        for entry in backend.readdir(&dir).await? {
            if entry.write_policy != Some(VfsWritePolicy::ManagersOnly) {
                return Err(VfsError::PermissionDenied);
            }
            let rel = if prefix.is_empty() {
                entry.name.as_str().to_owned()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            let kind_tag = match entry.kind {
                VfsNodeKind::Directory => b'D',
                VfsNodeKind::File => b'F',
                VfsNodeKind::AppendLog => b'L',
            };
            if entry.kind != VfsNodeKind::Directory {
                saw_file = true;
                if entry.version_hex.is_none() || entry.resource_hex.is_none() {
                    all_files_versioned = false;
                }
            }
            records.push((
                rel.clone(),
                kind_tag,
                entry.resource_hex.unwrap_or_default(),
                entry.version_hex.unwrap_or_default(),
                entry.size,
            ));
            if entry.kind == VfsNodeKind::Directory {
                queue.push((dir.join_validated_segment(&entry.name), rel));
            }
        }
    }
    if !(saw_file && all_files_versioned) {
        return Ok(None);
    }
    records.sort_by(|a, b| a.0.cmp(&b.0));

    let mut hasher = blake3::Hasher::new();
    hasher.update(b"noosalt-app-meta-fp-v1\0");
    hasher.update(root_stat.resource_hex.as_deref().unwrap_or("").as_bytes());
    hasher.update(b"\0");
    for (rel, kind_tag, res_hex, ver_hex, size) in records {
        hasher.update(&[kind_tag, 0]);
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(res_hex.as_bytes());
        hasher.update(b"\0");
        hasher.update(ver_hex.as_bytes());
        hasher.update(b"\0");
        hasher.update(&size.to_be_bytes());
    }
    Ok(Some(hex::encode(hasher.finalize().as_bytes())))
}

pub(crate) async fn read_space_source_meta_cached(
    source_backend: &dyn VfsBackend,
    source_space: SpaceId,
    app_id: &str,
    cache: &CatalogSourceCache,
) -> Result<SourcePackageMeta, VfsError> {
    validate_package_id(app_id)?;
    if is_reserved_system_package(app_id) {
        return Err(VfsError::PermissionDenied);
    }
    let app_path = VfsPath::parse("/apps")?.join_segment(app_id)?;
    let meta_fp = verify_and_fingerprint_vfs_package(source_backend, &app_path).await?;
    if let Some(ref fp) = meta_fp
        && let Some(cached) = cache.get_if_matching(source_space, app_id, fp)
    {
        return Ok(cached);
    }

    let manifest_bytes = source_backend
        .read(&app_path.join_segment(PACKAGE_MANIFEST_FILE)?)
        .await?;
    let manifest = AppManifest::parse_validated(&manifest_bytes, app_id, false)?;
    let icon_data_url =
        Some(require_valid_package_icon(source_backend, &app_path, &manifest.icon).await?);
    let entry = SourcePackageMeta {
        meta_fingerprint: meta_fp,
        manifest,
        icon_data_url,
        tree_hash_hex: None,
    };
    if entry.meta_fingerprint.is_some() {
        cache.insert(source_space, app_id, entry.clone());
    }
    Ok(entry)
}

async fn ensure_space_source_tree_hash_cached(
    source_backend: &dyn VfsBackend,
    source_space: SpaceId,
    app_id: &str,
    meta: &SourcePackageMeta,
    cache: &CatalogSourceCache,
) -> Result<String, VfsError> {
    if let Some(ref existing_hash) = meta.tree_hash_hex {
        return Ok(existing_hash.clone());
    }
    let app_path = VfsPath::parse("/apps")?.join_segment(app_id)?;
    let tree_hash = hex::encode(compute_app_tree_hash(source_backend, &app_path).await?);
    if let Some(ref fp) = meta.meta_fingerprint {
        cache.set_tree_hash(source_space, app_id, fp, tree_hash.clone());
    }
    Ok(tree_hash)
}

async fn read_space_source_package_full(
    source_backend: &dyn VfsBackend,
    source_space: SpaceId,
    app_id: &str,
    cache: &CatalogSourceCache,
) -> Result<(AppManifest, String, Option<String>, Option<String>), VfsError> {
    let meta = read_space_source_meta_cached(source_backend, source_space, app_id, cache).await?;
    let tree_hash =
        ensure_space_source_tree_hash_cached(source_backend, source_space, app_id, &meta, cache)
            .await?;
    Ok((
        meta.manifest,
        tree_hash,
        meta.icon_data_url,
        meta.meta_fingerprint,
    ))
}

fn is_safe_cached_icon_data_url(url: &str) -> bool {
    url.len() <= MAX_CACHED_ICON_DATA_URL_LEN
        && (url.starts_with("data:image/svg+xml;base64,")
            || url.starts_with("data:image/png;base64,")
            || url.starts_with("data:image/webp;base64,")
            || url.starts_with("data:image/jpeg;base64,"))
}

async fn load_installed_icon(
    local_fs: &LocalFsBackend,
    rec: &InstalledPackageRecord,
) -> Option<String> {
    if let Some(ref cached) = rec.cached_icon_data_url
        && is_safe_cached_icon_data_url(cached)
    {
        return Some(cached.clone());
    }
    if rec.manifest.icon.is_empty() || !rec.is_materialized() {
        return None;
    }
    let pkg_root = pkg_materialized_root(rec).ok()?;
    load_safe_icon_data_url(local_fs, &pkg_root, &rec.manifest.icon).await
}

fn is_valid_hash_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

async fn is_space_crypto_ready(fabric: &Arc<dyn FabricFacade>, space: SpaceId) -> bool {
    fabric
        .domain_info(space.default_domain())
        .await
        .ok()
        .flatten()
        .is_some_and(|info| info.crypto_ready && !info.domain_roots.is_empty())
}

struct LocalPackageGrants {
    availability: PackageAvailabilityScope,
    enabled_spaces: Vec<String>,
    approved_mounts: Vec<ApprovedMount>,
    space_approved_mounts: BTreeMap<String, Vec<ApprovedMount>>,
    approved_capabilities: Vec<String>,
    manifest: AppManifest,
}

/// A2: Never allow editable Personal Space bookmarks to widen visibility (`SpaceScoped -> Global`
/// or injecting new `enabled_spaces`) for a package that retains any locally-approved capabilities.
fn clamp_reconciled_scope(
    prev_availability: PackageAvailabilityScope,
    prev_enabled_spaces: &[String],
    bm_availability: PackageAvailabilityScope,
    bm_enabled_spaces: &[String],
    has_approved_capabilities: bool,
) -> (PackageAvailabilityScope, Vec<String>) {
    if !has_approved_capabilities {
        return (bm_availability, bm_enabled_spaces.to_vec());
    }
    let availability = match (prev_availability, bm_availability) {
        (PackageAvailabilityScope::SpaceScoped, PackageAvailabilityScope::Global) => {
            PackageAvailabilityScope::SpaceScoped
        }
        _ => bm_availability,
    };
    let prev_set: BTreeSet<&str> = prev_enabled_spaces.iter().map(String::as_str).collect();
    let enabled_spaces = bm_enabled_spaces
        .iter()
        .filter(|s| prev_set.contains(s.as_str()))
        .cloned()
        .collect();
    (availability, enabled_spaces)
}

pub(crate) async fn reconcile_personal_packages(
    fabric: &Arc<dyn FabricFacade>,
    local_fs: &LocalFsBackend,
) -> Result<bool, VfsError> {
    let Some(personal) = ready_personal_space(fabric).await? else {
        return Ok(true);
    };
    let bookmarks_doc = load_personal_package_bookmarks(fabric, personal).await?;
    if bookmarks_doc.packages.is_empty() {
        return Ok(true);
    }
    let mut registry = load_registry(local_fs).await?;
    let mut changed = false;
    let mut all_settled = true;

    for bm in bookmarks_doc.packages {
        if validate_package_id(&bm.app_id).is_err() || is_reserved_system_package(&bm.app_id) {
            continue;
        }
        let Ok(src_space) = parse_space_id_hex(&bm.source_space_hex) else {
            continue;
        };
        if bm.removed {
            if let Some(pos) = registry.packages.iter().position(|r| {
                r.source_space_hex == bm.source_space_hex
                    && r.app_id == bm.app_id
                    && bm.updated_at_ms >= r.installed_at_ms
            }) {
                registry.packages.remove(pos);
                let pkg_root = pkg_install_root_hex(&bm.source_space_hex, &bm.app_id)?;
                local_fs.remove_tree(&pkg_root).await?;
                changed = true;
            }
            continue;
        }
        if !is_valid_hash_hex(&bm.installed_hash_hex) {
            continue;
        }

        let mut existing_materialized = false;
        let existing_prev_grants: Option<LocalPackageGrants>;
        if let Some(existing) = registry
            .packages
            .iter_mut()
            .find(|r| r.source_space_hex == bm.source_space_hex && r.app_id == bm.app_id)
        {
            if existing.installed_hash_hex == bm.installed_hash_hex {
                // A2: NEVER let editable Personal Space bookmarks escalate or overwrite locally
                // approved mounts/capabilities, and NEVER widen scope while capabilities are held!
                let (clamped_avail, clamped_spaces) = clamp_reconciled_scope(
                    existing.availability,
                    &existing.enabled_spaces,
                    bm.availability,
                    &bm.enabled_spaces,
                    !existing.approved_capabilities.is_empty(),
                );
                if existing.availability != clamped_avail
                    || existing.enabled_spaces != clamped_spaces
                {
                    existing.availability = clamped_avail;
                    existing.enabled_spaces = clamped_spaces;
                    changed = true;
                }
                continue;
            }
            if existing.installed_at_ms > bm.installed_at_ms {
                continue;
            }
            existing_materialized = existing.is_materialized();
            existing_prev_grants = Some(LocalPackageGrants {
                availability: existing.availability,
                enabled_spaces: existing.enabled_spaces.clone(),
                approved_mounts: existing.approved_mounts.clone(),
                space_approved_mounts: existing.space_approved_mounts.clone(),
                approved_capabilities: existing.approved_capabilities.clone(),
                manifest: existing.manifest.clone(),
            });
        } else {
            existing_prev_grants = None;
        }

        if !is_space_crypto_ready(fabric, src_space).await {
            all_settled = false;
            continue;
        }

        let src_backend = SpaceVfsBackend::for_space(Arc::clone(fabric), src_space);
        let app_src = VfsPath::parse("/apps")?.join_segment(&bm.app_id)?;
        let Ok(current_fp) = verify_and_fingerprint_vfs_package(&src_backend, &app_src).await
        else {
            all_settled = false;
            continue;
        };
        if let Some(ref expected_fp) = bm.source_meta_fingerprint {
            if current_fp.as_deref() != Some(expected_fp.as_str()) {
                all_settled = false;
                continue;
            }
        } else if existing_materialized {
            let Ok(tree_bytes) = compute_app_tree_hash(&src_backend, &app_src).await else {
                all_settled = false;
                continue;
            };
            if hex::encode(tree_bytes) != bm.installed_hash_hex {
                all_settled = false;
                continue;
            }
        }

        // Parse the authoritative `package.json` from `src_backend` rather than trusting
        // the unverified `bm.manifest` embedded in the synced Personal Space bookmark.
        let Ok(pkg_path) = app_src.join_segment("package.json") else {
            all_settled = false;
            continue;
        };
        let Ok(pkg_bytes) = src_backend.read(&pkg_path).await else {
            all_settled = false;
            continue;
        };
        let Ok(manifest) = AppManifest::parse_validated(&pkg_bytes, &bm.app_id, false) else {
            all_settled = false;
            continue;
        };

        let cached_icon = load_safe_icon_data_url(&src_backend, &app_src, &manifest.icon).await;

        // Personal Space bookmarks are untrusted for privilege escalation:
        // - Newly discovered cross-device bookmarks start with ZERO capabilities/mounts until
        //   explicitly approved locally via `install_or_update_package`.
        // - Existing local packages at most INTERSECT with previous locally-approved grants,
        //   and any permission/host/storage expansion blocks auto-reconcile until re-approved!
        let (granted_avail, granted_spaces, granted_mounts, granted_space_mounts, granted_caps) =
            match existing_prev_grants {
                None => (
                    bm.availability,
                    bm.enabled_spaces,
                    Vec::new(),
                    BTreeMap::new(),
                    Vec::new(),
                ),
                Some(LocalPackageGrants {
                    availability: prev_avail,
                    enabled_spaces: prev_spaces,
                    approved_mounts: prev_mounts,
                    space_approved_mounts: prev_space_mounts,
                    approved_capabilities: prev_caps,
                    manifest: prev_manifest,
                }) => {
                    if prev_manifest.has_expanded_permissions(&manifest) {
                        all_settled = false;
                        continue;
                    }
                    let Ok(clamped_bm_mounts) = validate_and_clamp_approved_mounts(
                        &manifest.requested_mounts,
                        bm.approved_mounts.clone(),
                    ) else {
                        continue;
                    };
                    let intersected_mounts =
                        intersect_approved_mounts(&prev_mounts, &clamped_bm_mounts)?;
                    let mut intersected_space = BTreeMap::new();
                    for (sp, mounts) in &bm.space_approved_mounts {
                        if let Some(prev_sp_mounts) = prev_space_mounts.get(sp)
                            && let Ok(clamped) = validate_and_clamp_approved_mounts(
                                &manifest.requested_mounts,
                                mounts.clone(),
                            )
                        {
                            let inter = intersect_approved_mounts(prev_sp_mounts, &clamped)?;
                            if !inter.is_empty() {
                                intersected_space.insert(sp.clone(), inter);
                            }
                        }
                    }
                    let declared_caps: BTreeSet<&str> =
                        manifest.capabilities.iter().map(String::as_str).collect();
                    let prev_cap_set: BTreeSet<&str> =
                        prev_caps.iter().map(String::as_str).collect();
                    let intersected_caps: Vec<String> = bm
                        .approved_capabilities
                        .iter()
                        .filter(|c| {
                            declared_caps.contains(c.as_str()) && prev_cap_set.contains(c.as_str())
                        })
                        .cloned()
                        .collect::<BTreeSet<_>>()
                        .into_iter()
                        .collect();
                    let (clamped_avail, clamped_spaces) = clamp_reconciled_scope(
                        prev_avail,
                        &prev_spaces,
                        bm.availability,
                        &bm.enabled_spaces,
                        !intersected_caps.is_empty(),
                    );
                    (
                        clamped_avail,
                        clamped_spaces,
                        intersected_mounts,
                        intersected_space,
                        intersected_caps,
                    )
                }
            };

        let perm_hash = manifest.compute_permission_set_hash(
            &bm.installed_hash_hex,
            &granted_caps,
            &granted_mounts,
        );
        let pkg_root = pkg_install_root_hex(&bm.source_space_hex, &bm.app_id)?;
        local_fs.remove_tree(&pkg_root).await?;
        registry
            .packages
            .retain(|r| !(r.source_space_hex == bm.source_space_hex && r.app_id == bm.app_id));
        registry.packages.push(InstalledPackageRecord {
            schema_version: SchemaVersionV1,
            app_id: bm.app_id,
            source_space_hex: bm.source_space_hex,
            source_path: bm.source_path,
            availability: granted_avail,
            enabled_spaces: granted_spaces,
            installed_hash_hex: bm.installed_hash_hex,
            permission_set_hash_hex: perm_hash,
            installed_at_ms: bm.installed_at_ms,
            manifest,
            approved_mounts: granted_mounts,
            space_approved_mounts: granted_space_mounts,
            approved_capabilities: granted_caps,
            installed_source_meta_fingerprint: current_fp,
            materialization: PackageMaterialization::Unmaterialized,
            cached_icon_data_url: cached_icon,
        });
        changed = true;
    }

    if changed {
        save_registry(local_fs, &registry).await?;
    }
    Ok(all_settled)
}

pub(crate) async fn list_installed_packages(
    sys: &SysTree,
    local_fs: &LocalFsBackend,
    space: SpaceId,
) -> Result<Vec<PackageSummary>, VfsError> {
    let space_hex = hex::encode(space.as_bytes());
    let builtin_ids = discover_builtin_app_ids(sys).await?;
    let registry = load_registry(local_fs).await?;

    let mut installed_map: BTreeMap<(String, String), InstalledPackageRecord> = BTreeMap::new();
    for rec in registry.packages {
        if rec.is_visible_in_space(&space_hex) && !is_reserved_system_package(&rec.app_id) {
            installed_map.insert((rec.source_space_hex.clone(), rec.app_id.clone()), rec);
        }
    }

    let mut out = Vec::new();
    for id in &builtin_ids {
        out.push(inspect_builtin_summary(sys, id).await?);
    }
    for (_, rec) in installed_map {
        let icon = load_installed_icon(local_fs, &rec).await;
        out.push(summary_from_installed(&rec, None, icon, &space_hex));
    }
    Ok(out)
}

pub(crate) async fn list_catalog_packages(
    fabric: &Arc<dyn FabricFacade>,
    sys: &SysTree,
    local_fs: &LocalFsBackend,
    cache: &CatalogSourceCache,
    space: SpaceId,
) -> Result<Vec<PackageSummary>, VfsError> {
    let space_hex = hex::encode(space.as_bytes());
    let space_backend = SpaceVfsBackend::for_space(Arc::clone(fabric), space);
    let builtin_ids = discover_builtin_app_ids(sys).await?;
    let registry = load_registry(local_fs).await?;

    let mut installed_map: BTreeMap<(String, String), InstalledPackageRecord> = BTreeMap::new();
    for rec in registry.packages {
        if rec.is_visible_in_space(&space_hex) && !is_reserved_system_package(&rec.app_id) {
            installed_map.insert((rec.source_space_hex.clone(), rec.app_id.clone()), rec);
        }
    }

    let mut space_sources: BTreeMap<(String, String), SourcePackageMeta> = BTreeMap::new();
    let apps_dir = VfsPath::parse("/apps")?;
    if let Ok(apps_stat) = space_backend.stat(&apps_dir).await
        && apps_stat.kind == VfsNodeKind::Directory
        && apps_stat.write_policy == Some(VfsWritePolicy::ManagersOnly)
        && let Ok(entries) = space_backend.readdir(&apps_dir).await
    {
        for entry in entries {
            if entry.kind == VfsNodeKind::Directory
                && validate_package_id(&entry.name).is_ok()
                && !is_reserved_system_package(&entry.name)
                && let Ok(parsed) =
                    read_space_source_meta_cached(&space_backend, space, &entry.name, cache).await
            {
                space_sources.insert((space_hex.clone(), entry.name.into_string()), parsed);
            }
        }
    }

    let mut out = Vec::new();
    for ((src_hex, app_id), meta) in &space_sources {
        if let Some(rec) = installed_map.remove(&(src_hex.clone(), app_id.clone())) {
            let source_hash = if meta.meta_fingerprint.is_some()
                && rec.installed_source_meta_fingerprint == meta.meta_fingerprint
            {
                rec.installed_hash_hex.clone()
            } else {
                ensure_space_source_tree_hash_cached(&space_backend, space, app_id, meta, cache)
                    .await
                    .unwrap_or_else(|_| rec.installed_hash_hex.clone())
            };
            let icon = if source_hash != rec.installed_hash_hex {
                meta.icon_data_url.clone()
            } else {
                load_installed_icon(local_fs, &rec)
                    .await
                    .or_else(|| meta.icon_data_url.clone())
            };
            out.push(summary_from_installed(
                &rec,
                Some((&meta.manifest, &source_hash)),
                icon,
                &space_hex,
            ));
        } else {
            let provides = meta.manifest.all_provides();
            let units = unit_summaries(&meta.manifest);
            let http_hosts = manifest_http_hosts(&meta.manifest);
            out.push(PackageSummary {
                app_id: app_id.clone(),
                source_space_hex: Some(src_hex.clone()),
                name: meta.manifest.name.clone(),
                version: meta.manifest.version.clone(),
                entry: meta.manifest.entry.clone(),
                icon_data_url: meta.icon_data_url.clone(),
                scope: meta.manifest.scope,
                description: meta.manifest.description.clone(),
                ui_kit: meta.manifest.ui_kit,
                launch_type: meta.manifest.launch_type,
                built_in: false,
                availability: PackageAvailabilityScope::SpaceScoped,
                source_path: format!("/apps/{app_id}"),
                install_status: PackageInstallStatus::NotInstalled,
                installed_hash_hex: None,
                source_hash_hex: meta.tree_hash_hex.clone(),
                permission_set_hash_hex: None,
                http_hosts,
                requested_mounts: meta.manifest.requested_mounts.clone(),
                approved_mounts: Vec::new(),
                requested_capabilities: meta.manifest.capabilities.clone(),
                approved_capabilities: Vec::new(),
                file_handlers: meta.manifest.file_handlers.clone(),
                services: meta.manifest.services.clone(),
                provides,
                units,
            });
        }
    }

    for (_, rec) in installed_map {
        let mut resolved_source: Option<(AppManifest, String, Option<String>)> = None;
        if let Ok(src_space) = parse_space_id_hex(&rec.source_space_hex) {
            let src_backend = SpaceVfsBackend::for_space(Arc::clone(fabric), src_space);
            if let Ok(meta) =
                read_space_source_meta_cached(&src_backend, src_space, &rec.app_id, cache).await
            {
                let source_hash = if meta.meta_fingerprint.is_some()
                    && rec.installed_source_meta_fingerprint == meta.meta_fingerprint
                {
                    Ok(rec.installed_hash_hex.clone())
                } else {
                    ensure_space_source_tree_hash_cached(
                        &src_backend,
                        src_space,
                        &rec.app_id,
                        &meta,
                        cache,
                    )
                    .await
                };
                if let Ok(source_hash) = source_hash {
                    resolved_source = Some((meta.manifest, source_hash, meta.icon_data_url));
                }
            }
        }
        let icon = match resolved_source {
            Some((_, ref src_hash, ref src_icon)) if src_hash != &rec.installed_hash_hex => {
                src_icon.clone()
            }
            Some((_, _, ref src_icon)) => load_installed_icon(local_fs, &rec)
                .await
                .or_else(|| src_icon.clone()),
            None => load_installed_icon(local_fs, &rec).await,
        };
        out.push(summary_from_installed(
            &rec,
            resolved_source.as_ref().map(|(m, h, _)| (m, h.as_str())),
            icon,
            &space_hex,
        ));
    }

    for id in builtin_ids {
        out.push(inspect_builtin_summary(sys, &id).await?);
    }

    Ok(out)
}

pub(crate) async fn inspect_catalog_package(
    fabric: &Arc<dyn FabricFacade>,
    sys: &SysTree,
    local_fs: &LocalFsBackend,
    cache: &CatalogSourceCache,
    target_space: SpaceId,
    source_space_hex: Option<&str>,
    app_id: &str,
) -> Result<PackageSummary, VfsError> {
    validate_package_id(app_id)?;
    let source_space = match source_space_hex.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => parse_space_id_hex(raw)?,
        None => target_space,
    };
    let source_hex = hex::encode(source_space.as_bytes());
    let target_hex = hex::encode(target_space.as_bytes());
    let source_backend = SpaceVfsBackend::for_space(Arc::clone(fabric), source_space);
    let builtin_ids = discover_builtin_app_ids(sys).await?;
    let is_builtin_id = builtin_ids.iter().any(|id| id == app_id);

    if is_reserved_system_package(app_id) {
        if let Ok(app_path) = VfsPath::parse("/apps")?.join_segment(app_id)
            && source_backend.stat(&app_path).await.is_ok()
        {
            return Err(VfsError::PermissionDenied);
        }
        return if is_builtin_id {
            inspect_builtin_summary(sys, app_id).await
        } else {
            Err(VfsError::PermissionDenied)
        };
    }

    let registry = load_registry(local_fs).await?;
    let installed = registry
        .packages
        .into_iter()
        .find(|r| r.source_space_hex == source_hex && r.app_id == app_id);

    match read_space_source_package_full(&source_backend, source_space, app_id, cache).await {
        Ok((manifest, source_hash, source_icon, _)) => {
            if let Some(rec) = installed {
                let icon = if source_hash != rec.installed_hash_hex {
                    source_icon
                } else {
                    load_installed_icon(local_fs, &rec).await.or(source_icon)
                };
                Ok(summary_from_installed(
                    &rec,
                    Some((&manifest, &source_hash)),
                    icon,
                    &target_hex,
                ))
            } else {
                let provides = manifest.all_provides();
                let units = unit_summaries(&manifest);
                let http_hosts = manifest_http_hosts(&manifest);
                let perm_hash = manifest.compute_permission_set_hash(
                    &source_hash,
                    &manifest.capabilities,
                    &manifest
                        .requested_mounts
                        .iter()
                        .map(|m| ApprovedMount {
                            mount_point: m.mount_point.clone(),
                            space_subpath: m.space_subpath.clone(),
                            writable: m.writable,
                        })
                        .collect::<Vec<_>>(),
                );
                Ok(PackageSummary {
                    app_id: app_id.to_owned(),
                    source_space_hex: Some(source_hex.clone()),
                    name: manifest.name,
                    version: manifest.version,
                    entry: manifest.entry,
                    icon_data_url: source_icon,
                    scope: manifest.scope,
                    description: manifest.description,
                    ui_kit: manifest.ui_kit,
                    launch_type: manifest.launch_type,
                    built_in: false,
                    availability: PackageAvailabilityScope::SpaceScoped,
                    source_path: display_source_path_for_space(&source_hex, app_id, &target_hex),
                    install_status: PackageInstallStatus::NotInstalled,
                    installed_hash_hex: None,
                    source_hash_hex: Some(source_hash),
                    permission_set_hash_hex: Some(perm_hash),
                    http_hosts,
                    requested_mounts: manifest.requested_mounts,
                    approved_mounts: Vec::new(),
                    requested_capabilities: manifest.capabilities,
                    approved_capabilities: Vec::new(),
                    file_handlers: manifest.file_handlers,
                    services: manifest.services,
                    provides,
                    units,
                })
            }
        }
        Err(VfsError::NotFound | VfsError::NotADirectory) => {
            if let Some(rec) = installed {
                let icon = load_installed_icon(local_fs, &rec).await;
                Ok(summary_from_installed(&rec, None, icon, &target_hex))
            } else {
                Err(VfsError::NotFound)
            }
        }
        Err(e) => Err(e),
    }
}

/// Snapshots the entire package source tree in a SINGLE walk into an immutable `MemoryBackend`,
/// simultaneously verifying `ManagersOnly` write policy, computing the metadata fingerprint,
/// reading exact verified file versions, and hashing those exact bytes (eliminating D5 TOCTOU).
async fn snapshot_verified_source_tree(
    source_backend: Arc<SpaceVfsBackend>,
    app_src: &VfsPath,
    app_id: &str,
) -> Result<(Arc<MemoryBackend>, AppManifest, String, Option<String>), VfsError> {
    let apps_dir = VfsPath::parse("/apps")?;
    let apps_stat = source_backend.stat(&apps_dir).await?;
    if apps_stat.kind != VfsNodeKind::Directory
        || apps_stat.write_policy != Some(VfsWritePolicy::ManagersOnly)
    {
        return Err(VfsError::PermissionDenied);
    }
    let root_stat = source_backend.stat(app_src).await?;
    if root_stat.kind != VfsNodeKind::Directory
        || root_stat.write_policy != Some(VfsWritePolicy::ManagersOnly)
    {
        return Err(VfsError::PermissionDenied);
    }

    let mut records: Vec<(String, u8, String, String, u64)> = Vec::new();
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
    let mut total_bytes: u64 = 0;
    let mut all_files_versioned = true;
    let mut saw_file = false;
    let mut queue = vec![(app_src.clone(), String::new())];
    while let Some((dir, prefix)) = queue.pop() {
        for entry in source_backend.readdir(&dir).await? {
            if entry.write_policy != Some(VfsWritePolicy::ManagersOnly) {
                return Err(VfsError::PermissionDenied);
            }
            let rel = if prefix.is_empty() {
                entry.name.as_str().to_owned()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            let kind_tag = match entry.kind {
                VfsNodeKind::Directory => b'D',
                VfsNodeKind::File => b'F',
                VfsNodeKind::AppendLog => b'L',
            };
            if entry.kind != VfsNodeKind::Directory {
                saw_file = true;
                if entry.version_hex.is_none() || entry.resource_hex.is_none() {
                    all_files_versioned = false;
                }
            }
            let child_path = dir.join_validated_segment(&entry.name);
            match entry.kind {
                VfsNodeKind::Directory => {
                    queue.push((child_path, rel.clone()));
                }
                VfsNodeKind::File => {
                    let bytes = match entry.version_hex.as_deref() {
                        Some(ver_hex) => source_backend.read_version(&child_path, ver_hex).await?,
                        None => source_backend.read(&child_path).await?,
                    };
                    total_bytes = total_bytes.saturating_add(bytes.len() as u64);
                    if files.len() >= MAX_PACKAGE_FILES || total_bytes > MAX_PACKAGE_TOTAL_BYTES {
                        return Err(VfsError::InvalidInput(
                            "package exceeds file count or total size limit".into(),
                        ));
                    }
                    files.push((rel.clone(), bytes));
                }
                VfsNodeKind::AppendLog => {}
            }
            records.push((
                rel,
                kind_tag,
                entry.resource_hex.unwrap_or_default(),
                entry.version_hex.unwrap_or_default(),
                entry.size,
            ));
        }
    }

    let meta_fp = if saw_file && all_files_versioned {
        records.sort_by(|a, b| a.0.cmp(&b.0));
        let mut fp_hasher = blake3::Hasher::new();
        fp_hasher.update(b"noosalt-app-meta-fp-v1\0");
        fp_hasher.update(root_stat.resource_hex.as_deref().unwrap_or("").as_bytes());
        fp_hasher.update(b"\0");
        for (rel, kind_tag, res_hex, ver_hex, size) in records {
            fp_hasher.update(&[kind_tag, 0]);
            fp_hasher.update(rel.as_bytes());
            fp_hasher.update(b"\0");
            fp_hasher.update(res_hex.as_bytes());
            fp_hasher.update(b"\0");
            fp_hasher.update(ver_hex.as_bytes());
            fp_hasher.update(b"\0");
            fp_hasher.update(&size.to_be_bytes());
        }
        Some(hex::encode(fp_hasher.finalize().as_bytes()))
    } else {
        None
    };

    files.sort_by(|a, b| a.0.cmp(&b.0));
    let src_mem = Arc::new(MemoryBackend::new());
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"noosalt-app-tree-v1\0");
    let mut created_dirs = BTreeSet::new();
    for (rel, bytes) in files {
        hasher.update(b"F\0");
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(&(bytes.len() as u64).to_be_bytes());
        hasher.update(&bytes);
        hasher.update(b"\0");

        let dst = VfsPath::root().join(&rel)?;
        let mut cur = VfsPath::root();
        if let Some(parent) = dst.parent() {
            for seg in parent.segments() {
                cur = cur.join_segment(seg)?;
                if created_dirs.insert(cur.clone()) {
                    src_mem.mkdir(&cur).await?;
                }
            }
        }
        src_mem.write(&dst, &bytes).await?;
    }
    let source_hash = hex::encode(hasher.finalize().as_bytes());
    let manifest_bytes = src_mem
        .read(&VfsPath::root().join_segment(PACKAGE_MANIFEST_FILE)?)
        .await?;
    let manifest = AppManifest::parse_validated(&manifest_bytes, app_id, false)?;
    let _ = require_valid_package_icon(&*src_mem, &VfsPath::root(), &manifest.icon).await?;
    Ok((src_mem, manifest, source_hash, meta_fp))
}

fn make_unique_stage_dir_name(
    fabric: &Arc<dyn FabricFacade>,
    source_hash: &str,
) -> Result<VfsSegment, VfsError> {
    let mut rand_bytes = [0u8; 4];
    fabric.fill_random(&mut rand_bytes);
    let prefix: String = source_hash.chars().take(20).collect();
    VfsSegment::parse(&format!("v-{prefix}-{}", hex::encode(rand_bytes)))
}

async fn write_memory_tree_to_local_staged(
    src: &MemoryBackend,
    local_fs: &LocalFsBackend,
    stage_root: &VfsPath,
) -> Result<(), VfsError> {
    let mut files = Vec::new();
    collect_tree_entries(src, &VfsPath::root(), &mut files).await?;
    local_fs.remove_tree(stage_root).await?;
    if let Err(err) = async {
        local_fs.ensure_dir_all(stage_root).await?;
        for (rel, bytes) in files {
            let dst = stage_root.join(&rel)?;
            if let Some(parent) = dst.parent() {
                local_fs.ensure_dir_all(&parent).await?;
            }
            local_fs.write(&dst, &bytes).await?;
        }
        Ok::<(), VfsError>(())
    }
    .await
    {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of failed staging directory while preserving prior active version"
        )]
        let _ = local_fs.remove_tree(stage_root).await;
        return Err(err);
    }
    Ok(())
}

async fn prune_superseded_pkg_dirs(
    local_fs: &LocalFsBackend,
    base_root: &VfsPath,
    active_dir_name: &VfsSegment,
) {
    let Ok(entries) = local_fs.readdir(base_root).await else {
        return;
    };
    for entry in entries {
        if &entry.name == active_dir_name {
            continue;
        }
        let stale = base_root.join_validated_segment(&entry.name);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort post-commit cleanup of superseded package version files"
        )]
        let _ = local_fs.remove_tree(&stale).await;
    }
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
pub(crate) async fn install_or_update_package(
    fabric: &Arc<dyn FabricFacade>,
    _sys: &SysTree,
    local_fs: &LocalFsBackend,
    cache: &CatalogSourceCache,
    target_space: SpaceId,
    source_space: SpaceId,
    app_id: &str,
    approved_mounts: Vec<ApprovedMount>,
    approved_capabilities: Vec<String>,
    availability: PackageAvailabilityScope,
    installed_at_ms: u64,
    expected_source_hash_hex: Option<&str>,
) -> Result<PackageSummary, VfsError> {
    validate_package_id(app_id)?;
    if is_reserved_system_package(app_id) {
        return Err(VfsError::PermissionDenied);
    }
    let source_hex = hex::encode(source_space.as_bytes());
    let target_hex = hex::encode(target_space.as_bytes());
    let source_backend = Arc::new(SpaceVfsBackend::for_space(Arc::clone(fabric), source_space));
    let app_src = VfsPath::parse("/apps")?.join_segment(app_id)?;
    cache.remove(source_space, app_id);

    // D5: Snapshot immutable source tree once, verify expected hash, and build strictly from that snapshot!
    let (src_mem, manifest, source_hash, meta_fp) =
        snapshot_verified_source_tree(source_backend, &app_src, app_id).await?;
    if let Some(expected_hash) = expected_source_hash_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
        && source_hash != expected_hash
    {
        return Err(VfsError::Conflict);
    }

    let (out_mem, _) = build_app_sandboxed(src_mem, &VfsPath::root(), &manifest).await?;

    let granted_mounts =
        validate_and_clamp_approved_mounts(&manifest.requested_mounts, approved_mounts)?;

    let declared_caps: BTreeSet<&str> = manifest.capabilities.iter().map(String::as_str).collect();
    let granted_caps: Vec<String> = approved_capabilities
        .into_iter()
        .filter(|c| declared_caps.contains(c.as_str()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    // D5: Write into an isolated unique versioned staging directory; NEVER wipe the currently active
    // materialized version before `save_registry` atomically switches the active pointer!
    let base_root = pkg_install_root_hex(&source_hex, app_id)?;
    let stage_dir_name = make_unique_stage_dir_name(fabric, &source_hash)?;
    let stage_root = base_root.join_validated_segment(&stage_dir_name);
    write_memory_tree_to_local_staged(&out_mem, local_fs, &stage_root).await?;
    let cached_icon =
        Some(require_valid_package_icon(local_fs, &stage_root, &manifest.icon).await?);

    let mut doc = load_registry(local_fs).await?;
    let prev = doc
        .packages
        .iter()
        .find(|r| r.source_space_hex == source_hex && r.app_id == app_id)
        .cloned();
    let mut enabled_spaces = prev
        .as_ref()
        .map(|p| p.enabled_spaces.clone())
        .unwrap_or_default();
    if target_hex != source_hex && !enabled_spaces.iter().any(|s| s == &target_hex) {
        enabled_spaces.push(target_hex.clone());
    }
    let mut space_approved_mounts = prev
        .as_ref()
        .map(|p| p.space_approved_mounts.clone())
        .unwrap_or_default();
    let prev_source_mounts = prev
        .as_ref()
        .map(|p| p.approved_mounts.clone())
        .unwrap_or_default();
    let source_mounts = if target_hex == source_hex {
        granted_mounts.clone()
    } else {
        space_approved_mounts.insert(target_hex.clone(), granted_mounts.clone());
        prev_source_mounts
    };

    let permission_set_hash_hex =
        manifest.compute_permission_set_hash(&source_hash, &granted_caps, &granted_mounts);

    if manifest
        .units
        .iter()
        .any(|u| u.storage.domain_data.is_some())
    {
        let pkg_ref = PackageRef::domain(source_space.default_domain(), app_id);
        let data_key = pkg_ref.domain_local_key();
        // Best-effort manager initialization of `data/<domainLocalKey>` in `target_space`:
        // succeeds for Owner/Manager; ordinary Editors gracefully degrade on launch.
        #[expect(
            clippy::let_underscore_must_use,
            reason = "non-manager users may install locally; manager initializes domain /data root"
        )]
        let _ = ensure_app_data_dir(fabric, target_space.default_domain(), &data_key).await;
    }

    let record = InstalledPackageRecord {
        schema_version: SchemaVersionV1,
        app_id: app_id.to_owned(),
        source_space_hex: source_hex.clone(),
        source_path: format!("/apps/{app_id}"),
        availability,
        enabled_spaces: enabled_spaces.clone(),
        installed_hash_hex: source_hash.clone(),
        permission_set_hash_hex: permission_set_hash_hex.clone(),
        installed_at_ms,
        manifest: manifest.clone(),
        approved_mounts: source_mounts.clone(),
        space_approved_mounts: space_approved_mounts.clone(),
        approved_capabilities: granted_caps.clone(),
        installed_source_meta_fingerprint: meta_fp.clone(),
        materialization: PackageMaterialization::Materialized {
            dir: stage_dir_name.clone(),
        },
        cached_icon_data_url: cached_icon.clone(),
    };

    doc.packages
        .retain(|r| !(r.source_space_hex == source_hex && r.app_id == app_id));
    doc.packages.push(record.clone());
    save_registry(local_fs, &doc).await?;
    prune_superseded_pkg_dirs(local_fs, &base_root, &stage_dir_name).await;

    if let Some(personal) = ready_personal_space(fabric).await? {
        let bookmark = PersonalPackageBookmark {
            app_id: app_id.to_owned(),
            source_space_hex: source_hex.clone(),
            source_path: record.source_path.clone(),
            availability,
            enabled_spaces,
            installed_hash_hex: source_hash.clone(),
            permission_set_hash_hex,
            installed_at_ms,
            updated_at_ms: installed_at_ms,
            removed: false,
            approved_mounts: source_mounts,
            space_approved_mounts,
            approved_capabilities: granted_caps,
            manifest: manifest.clone(),
            source_meta_fingerprint: meta_fp,
        };
        upsert_personal_package_bookmark(fabric, personal, bookmark).await?;
    }

    Ok(summary_from_installed(
        &record,
        Some((&manifest, &source_hash)),
        cached_icon,
        &target_hex,
    ))
}

pub(crate) async fn is_package_installed_in_any_space(
    local_fs: &LocalFsBackend,
    source_space_hex: Option<&str>,
    app_id: &str,
) -> Result<bool, VfsError> {
    let registry = load_registry(local_fs).await?;
    Ok(registry.packages.iter().any(|r| {
        r.app_id == app_id && source_space_hex.is_none_or(|src| r.source_space_hex == src)
    }))
}

pub(crate) async fn uninstall_package(
    fabric: &Arc<dyn FabricFacade>,
    local_fs: &LocalFsBackend,
    source_space: SpaceId,
    app_id: &str,
    uninstalled_at_ms: u64,
) -> Result<bool, VfsError> {
    if is_reserved_system_package(app_id) {
        return Err(VfsError::PermissionDenied);
    }
    let source_hex = hex::encode(source_space.as_bytes());
    let mut doc = load_registry(local_fs).await?;
    let before = doc.packages.len();
    doc.packages
        .retain(|r| !(r.source_space_hex == source_hex && r.app_id == app_id));
    if doc.packages.len() == before {
        return Ok(false);
    }
    let pkg_root = pkg_install_root_hex(&source_hex, app_id)?;
    local_fs.remove_tree(&pkg_root).await?;
    save_registry(local_fs, &doc).await?;
    if let Some(personal) = ready_personal_space(fabric).await? {
        tombstone_personal_package_bookmark(
            fabric,
            personal,
            &source_hex,
            app_id,
            uninstalled_at_ms,
        )
        .await?;
    }
    Ok(true)
}

async fn materialize_installed_package(
    fabric: &Arc<dyn FabricFacade>,
    local_fs: &LocalFsBackend,
    cache: &CatalogSourceCache,
    rec: InstalledPackageRecord,
) -> Result<InstalledPackageRecord, VfsError> {
    let src_space = parse_space_id_hex(&rec.source_space_hex)?;
    if !is_space_crypto_ready(fabric, src_space).await {
        return Err(VfsError::NotFound);
    }

    let src_backend = Arc::new(SpaceVfsBackend::for_space(Arc::clone(fabric), src_space));
    let app_src = VfsPath::parse("/apps")?.join_segment(&rec.app_id)?;
    cache.remove(src_space, &rec.app_id);
    let (src_mem, manifest, source_hash, meta_fp) =
        snapshot_verified_source_tree(src_backend, &app_src, &rec.app_id).await?;
    if source_hash != rec.installed_hash_hex {
        return Err(VfsError::PermissionDenied);
    }
    if rec.manifest.has_expanded_permissions(&manifest) {
        return Err(VfsError::PermissionDenied);
    }
    let recomputed_perm_hash = manifest.compute_permission_set_hash(
        &source_hash,
        &rec.approved_capabilities,
        &rec.approved_mounts,
    );
    if !rec.permission_set_hash_hex.is_empty()
        && recomputed_perm_hash != rec.permission_set_hash_hex
    {
        return Err(VfsError::PermissionDenied);
    }

    let (out_mem, _) = build_app_sandboxed(src_mem, &VfsPath::root(), &manifest).await?;
    let base_root = pkg_install_root_hex(&rec.source_space_hex, &rec.app_id)?;
    let stage_dir_name = make_unique_stage_dir_name(fabric, &source_hash)?;
    let stage_root = base_root.join_validated_segment(&stage_dir_name);
    write_memory_tree_to_local_staged(&out_mem, local_fs, &stage_root).await?;
    let cached_icon =
        Some(require_valid_package_icon(local_fs, &stage_root, &manifest.icon).await?);

    let mut doc = load_registry(local_fs).await?;
    let mut updated = rec;
    updated.permission_set_hash_hex = recomputed_perm_hash;
    updated.manifest = manifest;
    updated.installed_source_meta_fingerprint = meta_fp;
    updated.materialization = PackageMaterialization::Materialized {
        dir: stage_dir_name.clone(),
    };
    updated.cached_icon_data_url = cached_icon;
    doc.packages.retain(|r| {
        !(r.source_space_hex == updated.source_space_hex && r.app_id == updated.app_id)
    });
    doc.packages.push(updated.clone());
    save_registry(local_fs, &doc).await?;
    prune_superseded_pkg_dirs(local_fs, &base_root, &stage_dir_name).await;
    Ok(updated)
}

pub(crate) async fn resolve_builtin_package(
    sys: &Arc<SysTree>,
    app_id: &str,
) -> Result<ResolvedRunnablePackage, VfsError> {
    validate_package_id(app_id)?;
    if !is_reserved_system_package(app_id) {
        return Err(VfsError::PermissionDenied);
    }
    let builtin_ids = discover_builtin_app_ids(sys).await?;
    if !builtin_ids.iter().any(|id| id == app_id) {
        return Err(VfsError::NotFound);
    }
    let app_root = VfsPath::parse("/apps")?.join_segment(app_id)?;
    let sys_backend = sys.backend();
    let manifest_bytes = sys_backend
        .read(&app_root.join_segment(PACKAGE_MANIFEST_FILE)?)
        .await?;
    let manifest = AppManifest::parse_validated(&manifest_bytes, app_id, true)?;
    let hash_hex = sys.tree_hash_hex(app_id, &app_root).await?;
    let mounts: Vec<ApprovedMount> = manifest
        .requested_mounts
        .iter()
        .map(|m| ApprovedMount {
            mount_point: m.mount_point.clone(),
            space_subpath: m.space_subpath.clone(),
            writable: m.writable,
        })
        .collect();
    let caps = manifest.capabilities.clone();
    let sub: Arc<dyn VfsBackend> = Arc::new(ReadOnlyBackend::new(Arc::new(SubtreeBackend::new(
        sys_backend.clone(),
        app_root,
    ))));
    Ok(ResolvedRunnablePackage {
        app_id: app_id.to_owned(),
        source_space: None,
        source_space_hex: None,
        built_in: true,
        manifest,
        approved_mounts: mounts,
        approved_capabilities: caps,
        tree_hash_hex: hash_hex,
        app_backend: sub,
    })
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit package resolution parameters match process manager call contract"
)]
pub(crate) async fn resolve_runnable_package(
    fabric: &Arc<dyn FabricFacade>,
    sys: &Arc<SysTree>,
    local_fs: &Arc<LocalFsBackend>,
    cache: &CatalogSourceCache,
    target_space: SpaceId,
    source_space_hex: Option<&str>,
    app_id: &str,
    rescue_mode: bool,
) -> Result<ResolvedRunnablePackage, VfsError> {
    validate_package_id(app_id)?;
    let explicit_src = source_space_hex.map(str::trim).filter(|s| !s.is_empty());

    if is_reserved_system_package(app_id) {
        if explicit_src.is_some() {
            return Err(VfsError::NotFound);
        }
        return resolve_builtin_package(sys, app_id).await;
    }

    if rescue_mode {
        return Err(VfsError::PermissionDenied);
    }

    let target_hex = hex::encode(target_space.as_bytes());
    let registry = load_registry(local_fs).await?;
    let visible: Vec<InstalledPackageRecord> = registry
        .packages
        .into_iter()
        .filter(|r| r.app_id == app_id && r.is_visible_in_space(&target_hex))
        .collect();

    let mut rec = match explicit_src {
        Some(src_hex) => visible
            .into_iter()
            .find(|r| r.source_space_hex == src_hex)
            .ok_or(VfsError::NotFound)?,
        None => {
            if let Some(pos) = visible
                .iter()
                .position(|r| r.source_space_hex == target_hex)
            {
                visible.into_iter().nth(pos).ok_or(VfsError::NotFound)?
            } else if visible.is_empty() {
                return Err(VfsError::NotFound);
            } else if visible.len() == 1 {
                visible.into_iter().next().ok_or(VfsError::NotFound)?
            } else {
                return Err(VfsError::InvalidInput(format!(
                    "ambiguous package id '{app_id}' across multiple source spaces; specify source_space_hex"
                )));
            }
        }
    };

    if !rec.is_materialized() {
        rec = materialize_installed_package(fabric, local_fs, cache, rec).await?;
    }

    let src_space = parse_space_id_hex(&rec.source_space_hex)?;
    let pkg_root = pkg_materialized_root(&rec)?;
    let approved_mounts = rec.approved_mounts_for_space(&target_hex);
    let sub: Arc<dyn VfsBackend> = Arc::new(ReadOnlyBackend::new(Arc::new(SubtreeBackend::new(
        local_fs.clone(),
        pkg_root,
    ))));
    Ok(ResolvedRunnablePackage {
        app_id: rec.app_id,
        source_space: Some(src_space),
        source_space_hex: Some(rec.source_space_hex),
        built_in: false,
        manifest: rec.manifest,
        approved_mounts,
        approved_capabilities: rec.approved_capabilities,
        tree_hash_hex: rec.installed_hash_hex,
        app_backend: sub,
    })
}
