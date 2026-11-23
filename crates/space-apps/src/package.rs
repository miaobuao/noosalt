use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};

use peer_runtime::RuntimeHandle;
use protocol_types::SpaceId;
use replica_kernel::repository::{InstallationRepository, ObjectRepository};
use serde::{Deserialize, Serialize};
use space_vfs::{
    MemoryBackend, ReadOnlyBackend, StaticTreeBackend, SubtreeBackend, VfsBackend, VfsError,
    VfsNodeKind, VfsPath, VfsWritePolicy,
};
use space_vfs_adapters::{LocalFsBackend, SpaceBackend, map_runtime_err};

use crate::manifest::{
    AppManifest, ApprovedMount, FileHandlerSpec, LaunchMode, RequestedMount, ServiceSpec,
    UnitActivation, UnitKind, build_app_sandboxed, collect_tree_entries, compute_app_tree_hash,
    is_reserved_system_package, load_safe_icon_data_url, validate_app_mount_point,
    validate_package_id,
};
use crate::personal::{
    PersonalPackageBookmark, load_personal_package_bookmarks, ready_personal_space,
    tombstone_personal_package_bookmark, upsert_personal_package_bookmark,
};

static BUILTIN_TREE_HASH_CACHE: OnceLock<StdMutex<BTreeMap<(u64, String), String>>> =
    OnceLock::new();

pub(crate) fn parse_space_id_hex(raw: &str) -> Result<SpaceId, VfsError> {
    let trimmed = raw.trim();
    let bytes = hex::decode(trimmed)
        .map_err(|_| VfsError::InvalidInput(format!("invalid space hex '{raw}'")))?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| VfsError::InvalidInput(format!("invalid space hex '{raw}'")))?;
    Ok(SpaceId::from_bytes(arr))
}

async fn cached_builtin_tree_hash(
    sys: &StaticTreeBackend,
    app_id: &str,
    app_root: &VfsPath,
) -> Result<String, VfsError> {
    let key = (sys.instance_id(), app_id.to_owned());
    let cache = BUILTIN_TREE_HASH_CACHE.get_or_init(|| StdMutex::new(BTreeMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some(cached) = guard.get(&key)
    {
        return Ok(cached.clone());
    }
    let hash_hex = hex::encode(compute_app_tree_hash(sys, app_root).await?);
    if let Ok(mut guard) = cache.lock() {
        guard.insert(key, hash_hex.clone());
    }
    Ok(hash_hex)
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

fn default_schema_version() -> u64 {
    1
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum PackageAvailabilityScope {
    Global,
    #[default]
    SpaceScoped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PackageSourceKind {
    BuiltIn,
    SpaceCatalog,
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
    pub launch_mode: LaunchMode,
    pub provides: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstalledPackageRecord {
    #[serde(default = "default_schema_version")]
    pub schema_version: u64,
    pub app_id: String,
    pub source_space_hex: String,
    pub source_path: String,
    #[serde(default)]
    pub availability: PackageAvailabilityScope,
    #[serde(default)]
    pub enabled_spaces: Vec<String>,
    pub installed_hash_hex: String,
    pub installed_at_ms: u64,
    pub manifest: AppManifest,
    #[serde(default)]
    pub approved_mounts: Vec<ApprovedMount>,
    #[serde(default)]
    pub space_approved_mounts: BTreeMap<String, Vec<ApprovedMount>>,
    #[serde(default)]
    pub approved_capabilities: Vec<String>,
}

impl InstalledPackageRecord {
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

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct PackageRegistryDoc {
    #[serde(default = "default_schema_version")]
    schema_version: u64,
    #[serde(default)]
    packages: Vec<InstalledPackageRecord>,
}

impl Default for PackageRegistryDoc {
    fn default() -> Self {
        Self {
            schema_version: 1,
            packages: Vec::new(),
        }
    }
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
    pub accent: Option<String>,
    pub description: Option<String>,
    pub ui_kit: bool,
    pub launch_mode: LaunchMode,
    pub built_in: bool,
    #[serde(default)]
    pub availability: PackageAvailabilityScope,
    pub source_path: String,
    pub install_status: PackageInstallStatus,
    pub installed_hash_hex: Option<String>,
    pub source_hash_hex: String,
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

fn registry_path() -> Result<VfsPath, VfsError> {
    VfsPath::parse("/apps/registry.json")
}

fn pkg_install_root_hex(source_space_hex: &str, app_id: &str) -> Result<VfsPath, VfsError> {
    VfsPath::parse(&format!("/apps/pkg/{source_space_hex}"))?.join_segment(app_id)
}

async fn load_registry<R, O>(
    local_fs: &LocalFsBackend<R, O>,
) -> Result<PackageRegistryDoc, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    match local_fs.read(&registry_path()?).await {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| VfsError::Backend(format!("corrupt package registry: {e}"))),
        Err(VfsError::NotFound) => Ok(PackageRegistryDoc::default()),
        Err(e) => Err(e),
    }
}

async fn save_registry<R, O>(
    local_fs: &LocalFsBackend<R, O>,
    doc: &PackageRegistryDoc,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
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
            launch_mode: u.launch_mode,
            provides: u.provides.clone(),
        })
        .collect()
}

/// Dynamically discover built-in system packages under `/apps/com.noosalt.*` in `sys`.
pub async fn discover_builtin_app_ids(sys: &StaticTreeBackend) -> Result<Vec<String>, VfsError> {
    let Ok(apps_dir) = VfsPath::parse("/apps") else {
        return Ok(Vec::new());
    };
    let Ok(entries) = sys.readdir(&apps_dir).await else {
        return Ok(Vec::new());
    };
    let mut ids = Vec::new();
    for entry in entries {
        if entry.kind == VfsNodeKind::Directory
            && validate_package_id(&entry.name).is_ok()
            && is_reserved_system_package(&entry.name)
        {
            let manifest_path = apps_dir
                .join_segment(&entry.name)?
                .join_segment("manifest.json")?;
            if sys.stat(&manifest_path).await.is_ok() {
                ids.push(entry.name);
            }
        }
    }
    Ok(ids)
}

async fn inspect_builtin_summary(
    sys: &StaticTreeBackend,
    app_id: &str,
) -> Result<PackageSummary, VfsError> {
    let app_root = VfsPath::parse("/apps")?.join_segment(app_id)?;
    let manifest_bytes = sys.read(&app_root.join_segment("manifest.json")?).await?;
    let manifest = AppManifest::parse_validated(&manifest_bytes, app_id, true)?;
    let icon_data_url = load_safe_icon_data_url(sys, &app_root, manifest.icon.as_deref()).await;
    let hash_hex = cached_builtin_tree_hash(sys, app_id, &app_root).await?;
    let default_mounts: Vec<ApprovedMount> = manifest
        .requested_mounts
        .iter()
        .map(|m| ApprovedMount {
            mount_point: m.mount_point.clone(),
            space_subpath: m.space_subpath.clone(),
            writable: m.writable,
        })
        .collect();
    let provides = manifest.all_provides();
    let units = unit_summaries(&manifest);
    Ok(PackageSummary {
        app_id: manifest.id.clone(),
        source_space_hex: None,
        name: manifest.name,
        version: manifest.version,
        entry: manifest.entry,
        icon_data_url,
        accent: manifest.accent,
        description: manifest.description,
        ui_kit: manifest.ui_kit,
        launch_mode: manifest.launch_mode,
        built_in: true,
        availability: PackageAvailabilityScope::Global,
        source_path: format!("/sys/apps/{app_id}"),
        install_status: PackageInstallStatus::BuiltIn,
        installed_hash_hex: Some(hash_hex.clone()),
        source_hash_hex: hash_hex,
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
        format!("/space/apps/{app_id}")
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

    let provides = latest_manifest.all_provides();
    let units = unit_summaries(&latest_manifest);

    PackageSummary {
        app_id: record.app_id.clone(),
        source_space_hex: Some(record.source_space_hex.clone()),
        name: latest_manifest.name,
        version: latest_manifest.version,
        entry: latest_manifest.entry,
        icon_data_url,
        accent: latest_manifest.accent,
        description: latest_manifest.description,
        ui_kit: latest_manifest.ui_kit,
        launch_mode: latest_manifest.launch_mode,
        built_in: false,
        availability: record.availability,
        source_path: display_source_path_for_space(
            &record.source_space_hex,
            &record.app_id,
            target_space_hex,
        ),
        install_status: status,
        installed_hash_hex: Some(record.installed_hash_hex.clone()),
        source_hash_hex: latest_hash,
        requested_mounts: latest_manifest.requested_mounts,
        approved_mounts: record.approved_mounts_for_space(target_space_hex),
        requested_capabilities: latest_manifest.capabilities,
        approved_capabilities: record.approved_capabilities.clone(),
        file_handlers: latest_manifest.file_handlers,
        services: latest_manifest.services,
        provides,
        units,
    }
}

async fn verify_space_package_managers_only<R, O>(
    space_backend: &SpaceBackend<R, O>,
    app_root: &VfsPath,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let apps_dir = VfsPath::parse("/apps")?;
    let apps_stat = space_backend.stat(&apps_dir).await?;
    if apps_stat.kind != VfsNodeKind::Directory
        || apps_stat.write_policy != Some(VfsWritePolicy::ManagersOnly)
    {
        return Err(VfsError::PermissionDenied);
    }
    let root_stat = space_backend.stat(app_root).await?;
    if root_stat.kind != VfsNodeKind::Directory
        || root_stat.write_policy != Some(VfsWritePolicy::ManagersOnly)
    {
        return Err(VfsError::PermissionDenied);
    }
    let mut queue = vec![app_root.clone()];
    while let Some(dir) = queue.pop() {
        for entry in space_backend.readdir(&dir).await? {
            if entry.write_policy != Some(VfsWritePolicy::ManagersOnly) {
                return Err(VfsError::PermissionDenied);
            }
            if entry.kind == VfsNodeKind::Directory {
                queue.push(dir.join_segment(&entry.name)?);
            }
        }
    }
    Ok(())
}

async fn read_space_source_package<R, O>(
    space_backend: &SpaceBackend<R, O>,
    app_id: &str,
) -> Result<(AppManifest, String, Option<String>), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    validate_package_id(app_id)?;
    if is_reserved_system_package(app_id) {
        return Err(VfsError::PermissionDenied);
    }
    let app_path = VfsPath::parse("/apps")?.join_segment(app_id)?;
    verify_space_package_managers_only(space_backend, &app_path).await?;
    let manifest_bytes = space_backend
        .read(&app_path.join_segment("manifest.json")?)
        .await?;
    let manifest = AppManifest::parse_validated(&manifest_bytes, app_id, false)?;
    let tree_hash = hex::encode(compute_app_tree_hash(space_backend, &app_path).await?);
    let icon_data_url =
        load_safe_icon_data_url(space_backend, &app_path, manifest.icon.as_deref()).await;
    Ok((manifest, tree_hash, icon_data_url))
}

async fn load_installed_icon<R, O>(
    local_fs: &LocalFsBackend<R, O>,
    rec: &InstalledPackageRecord,
) -> Option<String>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let pkg_root = pkg_install_root_hex(&rec.source_space_hex, &rec.app_id).ok()?;
    load_safe_icon_data_url(local_fs, &pkg_root, rec.manifest.icon.as_deref()).await
}

pub(crate) async fn reconcile_personal_packages<R, O>(
    runtime: &RuntimeHandle<R, O>,
    local_fs: &LocalFsBackend<R, O>,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let Some(personal) = ready_personal_space(runtime).await? else {
        return Ok(());
    };
    let bookmarks_doc = load_personal_package_bookmarks(runtime, personal).await?;
    if bookmarks_doc.packages.is_empty() {
        return Ok(());
    }
    let mut registry = load_registry(local_fs).await?;
    let spaces = runtime
        .list_spaces_committed()
        .await
        .map_err(map_runtime_err)?;
    let mut changed = false;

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

        if let Some(existing) = registry
            .packages
            .iter_mut()
            .find(|r| r.source_space_hex == bm.source_space_hex && r.app_id == bm.app_id)
        {
            if existing.installed_hash_hex == bm.installed_hash_hex {
                let mut clamped_space_mounts = BTreeMap::new();
                for (sp, mounts) in &bm.space_approved_mounts {
                    if let Ok(clamped) = validate_and_clamp_approved_mounts(
                        &existing.manifest.requested_mounts,
                        mounts.clone(),
                    ) {
                        clamped_space_mounts.insert(sp.clone(), clamped);
                    }
                }
                let Ok(clamped_mounts) = validate_and_clamp_approved_mounts(
                    &existing.manifest.requested_mounts,
                    bm.approved_mounts.clone(),
                ) else {
                    continue;
                };
                let declared_caps: BTreeSet<&str> = existing
                    .manifest
                    .capabilities
                    .iter()
                    .map(String::as_str)
                    .collect();
                let clamped_caps: Vec<String> = bm
                    .approved_capabilities
                    .iter()
                    .filter(|c| declared_caps.contains(c.as_str()))
                    .cloned()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                if existing.availability != bm.availability
                    || existing.enabled_spaces != bm.enabled_spaces
                    || existing.approved_mounts != clamped_mounts
                    || existing.space_approved_mounts != clamped_space_mounts
                    || existing.approved_capabilities != clamped_caps
                {
                    existing.availability = bm.availability;
                    existing.enabled_spaces = bm.enabled_spaces.clone();
                    existing.approved_mounts = clamped_mounts;
                    existing.space_approved_mounts = clamped_space_mounts;
                    existing.approved_capabilities = clamped_caps;
                    changed = true;
                }
                continue;
            }
            if existing.installed_at_ms > bm.installed_at_ms {
                continue;
            }
        }

        if !spaces
            .iter()
            .any(|s| s.space == src_space && s.crypto_ready)
        {
            continue;
        }
        let src_backend = Arc::new(SpaceBackend::new(runtime.clone(), src_space));
        let app_src = VfsPath::parse("/apps")?.join_segment(&bm.app_id)?;
        if verify_space_package_managers_only(&src_backend, &app_src)
            .await
            .is_err()
        {
            continue;
        }
        let Ok(manifest_bytes) = src_backend
            .read(&app_src.join_segment("manifest.json")?)
            .await
        else {
            continue;
        };
        let Ok(manifest) = AppManifest::parse_validated(&manifest_bytes, &bm.app_id, false) else {
            continue;
        };
        let Ok(tree_bytes) = compute_app_tree_hash(&*src_backend, &app_src).await else {
            continue;
        };
        let source_hash = hex::encode(tree_bytes);
        if source_hash != bm.installed_hash_hex {
            continue;
        }
        let Ok((out_mem, _)) = build_app_sandboxed(src_backend, &app_src, &manifest).await else {
            continue;
        };
        let Ok(granted_mounts) = validate_and_clamp_approved_mounts(
            &manifest.requested_mounts,
            bm.approved_mounts.clone(),
        ) else {
            continue;
        };
        let mut granted_space_mounts = BTreeMap::new();
        for (sp, mounts) in &bm.space_approved_mounts {
            if let Ok(clamped) =
                validate_and_clamp_approved_mounts(&manifest.requested_mounts, mounts.clone())
            {
                granted_space_mounts.insert(sp.clone(), clamped);
            }
        }
        let declared_caps: BTreeSet<&str> =
            manifest.capabilities.iter().map(String::as_str).collect();
        let granted_caps: Vec<String> = bm
            .approved_capabilities
            .iter()
            .filter(|c| declared_caps.contains(c.as_str()))
            .cloned()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let pkg_root = pkg_install_root_hex(&bm.source_space_hex, &bm.app_id)?;
        write_memory_tree_to_local(&out_mem, local_fs, &pkg_root).await?;
        registry
            .packages
            .retain(|r| !(r.source_space_hex == bm.source_space_hex && r.app_id == bm.app_id));
        registry.packages.push(InstalledPackageRecord {
            schema_version: 1,
            app_id: bm.app_id,
            source_space_hex: bm.source_space_hex,
            source_path: bm.source_path,
            availability: bm.availability,
            enabled_spaces: bm.enabled_spaces,
            installed_hash_hex: source_hash,
            installed_at_ms: bm.installed_at_ms,
            manifest,
            approved_mounts: granted_mounts,
            space_approved_mounts: granted_space_mounts,
            approved_capabilities: granted_caps,
        });
        changed = true;
    }

    if changed {
        save_registry(local_fs, &registry).await?;
    }
    Ok(())
}

/// Return installed packages visible in `space`: all immutable built-in `/sys/apps/com.noosalt.*`
/// packages PLUS installed Space packages from this space, global tools, or space-enabled tools.
pub async fn list_installed_packages<R, O>(
    sys: &StaticTreeBackend,
    local_fs: &LocalFsBackend<R, O>,
    space: SpaceId,
) -> Result<Vec<PackageSummary>, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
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

/// Return full catalog for `space`: valid non-reserved Space source packages in `space`,
/// installed visible Space packages (local & cross-space), and built-in `com.noosalt.*` packages.
pub async fn list_catalog_packages<R, O>(
    runtime: &RuntimeHandle<R, O>,
    sys: &StaticTreeBackend,
    local_fs: &LocalFsBackend<R, O>,
    space: SpaceId,
) -> Result<Vec<PackageSummary>, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let space_hex = hex::encode(space.as_bytes());
    let space_backend = SpaceBackend::new(runtime.clone(), space);
    let builtin_ids = discover_builtin_app_ids(sys).await?;
    let registry = load_registry(local_fs).await?;

    let mut installed_map: BTreeMap<(String, String), InstalledPackageRecord> = BTreeMap::new();
    for rec in registry.packages {
        if rec.is_visible_in_space(&space_hex) && !is_reserved_system_package(&rec.app_id) {
            installed_map.insert((rec.source_space_hex.clone(), rec.app_id.clone()), rec);
        }
    }

    let mut space_sources: BTreeMap<(String, String), (AppManifest, String, Option<String>)> =
        BTreeMap::new();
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
                && let Ok(parsed) = read_space_source_package(&space_backend, &entry.name).await
            {
                space_sources.insert((space_hex.clone(), entry.name), parsed);
            }
        }
    }

    let mut out = Vec::new();
    for ((src_hex, app_id), (manifest, source_hash, source_icon)) in &space_sources {
        if let Some(rec) = installed_map.remove(&(src_hex.clone(), app_id.clone())) {
            let icon = if source_hash != &rec.installed_hash_hex {
                source_icon.clone()
            } else {
                load_installed_icon(local_fs, &rec).await
            };
            out.push(summary_from_installed(
                &rec,
                Some((manifest, source_hash)),
                icon,
                &space_hex,
            ));
        } else {
            let provides = manifest.all_provides();
            let units = unit_summaries(manifest);
            out.push(PackageSummary {
                app_id: app_id.clone(),
                source_space_hex: Some(src_hex.clone()),
                name: manifest.name.clone(),
                version: manifest.version.clone(),
                entry: manifest.entry.clone(),
                icon_data_url: source_icon.clone(),
                accent: manifest.accent.clone(),
                description: manifest.description.clone(),
                ui_kit: manifest.ui_kit,
                launch_mode: manifest.launch_mode,
                built_in: false,
                availability: PackageAvailabilityScope::SpaceScoped,
                source_path: format!("/space/apps/{app_id}"),
                install_status: PackageInstallStatus::NotInstalled,
                installed_hash_hex: None,
                source_hash_hex: source_hash.clone(),
                requested_mounts: manifest.requested_mounts.clone(),
                approved_mounts: Vec::new(),
                requested_capabilities: manifest.capabilities.clone(),
                approved_capabilities: Vec::new(),
                file_handlers: manifest.file_handlers.clone(),
                services: manifest.services.clone(),
                provides,
                units,
            });
        }
    }

    for (_, rec) in installed_map {
        let remote_src = if let Ok(src_space) = parse_space_id_hex(&rec.source_space_hex) {
            let src_backend = SpaceBackend::new(runtime.clone(), src_space);
            read_space_source_package(&src_backend, &rec.app_id)
                .await
                .ok()
        } else {
            None
        };
        let icon = match remote_src {
            Some((_, ref src_hash, ref src_icon)) if src_hash != &rec.installed_hash_hex => {
                src_icon.clone()
            }
            _ => load_installed_icon(local_fs, &rec).await,
        };
        out.push(summary_from_installed(
            &rec,
            remote_src.as_ref().map(|(m, h, _)| (m, h.as_str())),
            icon,
            &space_hex,
        ));
    }

    for id in builtin_ids {
        out.push(inspect_builtin_summary(sys, &id).await?);
    }

    Ok(out)
}

pub async fn inspect_catalog_package<R, O>(
    runtime: &RuntimeHandle<R, O>,
    sys: &StaticTreeBackend,
    local_fs: &LocalFsBackend<R, O>,
    target_space: SpaceId,
    source_space_hex: Option<&str>,
    app_id: &str,
) -> Result<PackageSummary, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    validate_package_id(app_id)?;
    let source_space = match source_space_hex.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => parse_space_id_hex(raw)?,
        None => target_space,
    };
    let source_hex = hex::encode(source_space.as_bytes());
    let target_hex = hex::encode(target_space.as_bytes());
    let source_backend = SpaceBackend::new(runtime.clone(), source_space);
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

    match read_space_source_package(&source_backend, app_id).await {
        Ok((manifest, source_hash, source_icon)) => {
            if let Some(rec) = installed {
                let icon = if source_hash != rec.installed_hash_hex {
                    source_icon
                } else {
                    load_installed_icon(local_fs, &rec).await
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
                Ok(PackageSummary {
                    app_id: app_id.to_owned(),
                    source_space_hex: Some(source_hex.clone()),
                    name: manifest.name,
                    version: manifest.version,
                    entry: manifest.entry,
                    icon_data_url: source_icon,
                    accent: manifest.accent,
                    description: manifest.description,
                    ui_kit: manifest.ui_kit,
                    launch_mode: manifest.launch_mode,
                    built_in: false,
                    availability: PackageAvailabilityScope::SpaceScoped,
                    source_path: display_source_path_for_space(&source_hex, app_id, &target_hex),
                    install_status: PackageInstallStatus::NotInstalled,
                    installed_hash_hex: None,
                    source_hash_hex: source_hash,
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

async fn write_memory_tree_to_local<R, O>(
    src: &MemoryBackend,
    local_fs: &LocalFsBackend<R, O>,
    dst_root: &VfsPath,
) -> Result<(), VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let mut files = Vec::new();
    collect_tree_entries(src, &VfsPath::root(), &mut files).await?;
    local_fs.remove_tree(dst_root).await?;
    local_fs.ensure_dir_all(dst_root).await?;
    for (rel, bytes) in files {
        let dst = dst_root.join(&rel)?;
        if let Some(parent) = dst.parent() {
            local_fs.ensure_dir_all(&parent).await?;
        }
        local_fs.write(&dst, &bytes).await?;
    }
    Ok(())
}

/// Build and install (or update) a Space package into the user's immutable `/local`
/// snapshot repository after explicit approval, and mirror its bookmark to the
/// encrypted Personal Space when available. Rejects reserved `com.noosalt.*`.
#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
pub async fn install_or_update_package<R, O>(
    runtime: &RuntimeHandle<R, O>,
    _sys: &StaticTreeBackend,
    local_fs: &LocalFsBackend<R, O>,
    target_space: SpaceId,
    source_space: SpaceId,
    app_id: &str,
    approved_mounts: Vec<ApprovedMount>,
    approved_capabilities: Vec<String>,
    availability: PackageAvailabilityScope,
    installed_at_ms: u64,
) -> Result<PackageSummary, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    validate_package_id(app_id)?;
    if is_reserved_system_package(app_id) {
        return Err(VfsError::PermissionDenied);
    }
    let source_hex = hex::encode(source_space.as_bytes());
    let target_hex = hex::encode(target_space.as_bytes());
    let source_backend = Arc::new(SpaceBackend::new(runtime.clone(), source_space));
    let app_src = VfsPath::parse("/apps")?.join_segment(app_id)?;
    verify_space_package_managers_only(&source_backend, &app_src).await?;
    let manifest_bytes = source_backend
        .read(&app_src.join_segment("manifest.json")?)
        .await?;
    let manifest = AppManifest::parse_validated(&manifest_bytes, app_id, false)?;
    let source_hash = hex::encode(compute_app_tree_hash(&*source_backend, &app_src).await?);

    // Build and verify inside sandboxed `/src`(RO) -> `/out`(RW) BEFORE mutating `/local`.
    let (out_mem, _) = build_app_sandboxed(source_backend.clone(), &app_src, &manifest).await?;

    let granted_mounts =
        validate_and_clamp_approved_mounts(&manifest.requested_mounts, approved_mounts)?;

    let declared_caps: BTreeSet<&str> = manifest.capabilities.iter().map(String::as_str).collect();
    let granted_caps: Vec<String> = approved_capabilities
        .into_iter()
        .filter(|c| declared_caps.contains(c.as_str()))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let pkg_root = pkg_install_root_hex(&source_hex, app_id)?;
    write_memory_tree_to_local(&out_mem, local_fs, &pkg_root).await?;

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

    let record = InstalledPackageRecord {
        schema_version: 1,
        app_id: app_id.to_owned(),
        source_space_hex: source_hex.clone(),
        source_path: format!("/space/apps/{app_id}"),
        availability,
        enabled_spaces: enabled_spaces.clone(),
        installed_hash_hex: source_hash.clone(),
        installed_at_ms,
        manifest: manifest.clone(),
        approved_mounts: source_mounts.clone(),
        space_approved_mounts: space_approved_mounts.clone(),
        approved_capabilities: granted_caps.clone(),
    };

    doc.packages
        .retain(|r| !(r.source_space_hex == source_hex && r.app_id == app_id));
    doc.packages.push(record.clone());
    save_registry(local_fs, &doc).await?;

    if let Some(personal) = ready_personal_space(runtime).await? {
        let bookmark = PersonalPackageBookmark {
            app_id: app_id.to_owned(),
            source_space_hex: source_hex.clone(),
            source_path: record.source_path.clone(),
            availability,
            enabled_spaces,
            installed_hash_hex: source_hash.clone(),
            installed_at_ms,
            updated_at_ms: installed_at_ms,
            removed: false,
            approved_mounts: source_mounts,
            space_approved_mounts,
            approved_capabilities: granted_caps,
        };
        upsert_personal_package_bookmark(runtime, personal, bookmark).await?;
    }

    let icon = load_installed_icon(local_fs, &record).await;
    Ok(summary_from_installed(
        &record,
        Some((&manifest, &source_hash)),
        icon,
        &target_hex,
    ))
}

/// Check whether `(source_space_hex, app_id)` remains installed on this device.
pub(crate) async fn is_package_installed_in_any_space<R, O>(
    local_fs: &LocalFsBackend<R, O>,
    source_space_hex: Option<&str>,
    app_id: &str,
) -> Result<bool, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    let registry = load_registry(local_fs).await?;
    Ok(registry.packages.iter().any(|r| {
        r.app_id == app_id && source_space_hex.is_none_or(|src| r.source_space_hex == src)
    }))
}

/// Remove an installed Space package from the user's `/local` snapshot store
/// and tombstone its bookmark in the Personal Space if active.
/// Built-in `com.noosalt.*` packages cannot be uninstalled.
pub async fn uninstall_package<R, O>(
    runtime: &RuntimeHandle<R, O>,
    local_fs: &LocalFsBackend<R, O>,
    source_space: SpaceId,
    app_id: &str,
    uninstalled_at_ms: u64,
) -> Result<bool, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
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
    if let Some(personal) = ready_personal_space(runtime).await? {
        tombstone_personal_package_bookmark(
            runtime,
            personal,
            &source_hex,
            app_id,
            uninstalled_at_ms,
        )
        .await?;
    }
    Ok(true)
}

pub(crate) async fn resolve_runnable_package<R, O>(
    sys: &Arc<StaticTreeBackend>,
    local_fs: &Arc<LocalFsBackend<R, O>>,
    target_space: SpaceId,
    source_space_hex: Option<&str>,
    app_id: &str,
    rescue_mode: bool,
) -> Result<ResolvedRunnablePackage, VfsError>
where
    R: InstallationRepository + Send + 'static,
    O: ObjectRepository + Send + 'static,
{
    validate_package_id(app_id)?;
    let explicit_src = source_space_hex.map(str::trim).filter(|s| !s.is_empty());

    if is_reserved_system_package(app_id) {
        if explicit_src.is_some() {
            return Err(VfsError::NotFound);
        }
        let builtin_ids = discover_builtin_app_ids(sys).await?;
        if !builtin_ids.iter().any(|id| id == app_id) {
            return Err(VfsError::NotFound);
        }
        let app_root = VfsPath::parse("/apps")?.join_segment(app_id)?;
        let manifest_bytes = sys.read(&app_root.join_segment("manifest.json")?).await?;
        let manifest = AppManifest::parse_validated(&manifest_bytes, app_id, true)?;
        let hash_hex = cached_builtin_tree_hash(sys, app_id, &app_root).await?;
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
        let sub: Arc<dyn VfsBackend> = Arc::new(ReadOnlyBackend::new(Arc::new(
            SubtreeBackend::new(sys.clone(), app_root),
        )));
        return Ok(ResolvedRunnablePackage {
            app_id: app_id.to_owned(),
            source_space: None,
            source_space_hex: None,
            built_in: true,
            manifest,
            approved_mounts: mounts,
            approved_capabilities: caps,
            tree_hash_hex: hash_hex,
            app_backend: sub,
        });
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

    let rec = match explicit_src {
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

    let src_space = parse_space_id_hex(&rec.source_space_hex)?;
    let pkg_root = pkg_install_root_hex(&rec.source_space_hex, &rec.app_id)?;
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
