use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use peer_fabric::{FabricFacade, SpaceId};
use serde::{Deserialize, Serialize};
use space_vfs::{
    MemoryBackend, ReadOnlyBackend, SubtreeBackend, VfsBackend, VfsError, VfsNodeKind, VfsPath,
    VfsSegment, VfsWritePolicy,
};

use super::manifest::{
    AppManifest, ApprovedMount, DomainKind, FileHandlerSpec, LaunchType, LocalizedText,
    MAX_PACKAGE_FILES, MAX_PACKAGE_TOTAL_BYTES, PACKAGE_MANIFEST_FILE, PackageRef, RequestedMount,
    ServiceSpec, UnitActivation, UnitKind, build_app_sandboxed, collect_tree_entries,
    is_reserved_system_package, load_safe_icon_data_url, require_valid_package_icon,
    validate_app_mount_point, validate_capability_mutual_exclusion, validate_package_id,
};
use super::sys_tree::SysTree;
use crate::vfs::{LocalFsBackend, SchemaVersionV1, SpaceVfsBackend, ensure_app_data_dir};

const MAX_CACHED_ICON_DATA_URL_LEN: usize = 512 * 1024;

/// Deterministic cold-boot anchor: locates the account's default personal volume if crypto-ready.
pub(crate) async fn ready_personal_space(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<Option<SpaceId>, VfsError> {
    let Ok(status) = fabric.status().await else {
        return Ok(None);
    };
    let Some(user) = status.user() else {
        return Ok(None);
    };
    let personal = SpaceId::personal(user);
    let Ok(Some(info)) = fabric.domain_info(personal.default_domain()).await else {
        return Ok(None);
    };
    Ok((info.crypto_ready && !info.domain_roots.is_empty()).then_some(personal))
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

/// Normalizes a source package locator (bare `app_id`, `/<app_id>`, or `/apps/.../<app_id>`)
/// into a canonical `/apps/...` path inside `source_space` and its validated reverse-DNS `app_id`.
pub(crate) fn parse_source_package_path(raw: &str) -> Result<(VfsPath, String), VfsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(VfsError::InvalidInput(
            "source package path must not be empty".into(),
        ));
    }
    let apps_root = VfsPath::parse("/apps")?;
    let app_src = if !trimmed.starts_with('/') {
        validate_package_id(trimmed)?;
        apps_root.join_segment(trimmed)?
    } else {
        let parsed = VfsPath::parse(trimmed)?;
        if parsed.is_root() || parsed == apps_root {
            return Err(VfsError::InvalidPath);
        }
        if parsed.strip_prefix(&apps_root).is_some() {
            parsed
        } else {
            apps_root.join(parsed.as_str().trim_start_matches('/'))?
        }
    };
    let app_id = app_src.file_name().ok_or(VfsError::InvalidPath)?.to_owned();
    validate_package_id(&app_id)?;
    Ok((app_src, app_id))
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

/// Every locally installed third-party package is unconditionally sealed and materialized in a
/// versioned local directory under `/apps/pkg/<space>/<app_id>/`.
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
    pub materialized_dir: VfsSegment,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cached_icon_data_url: Option<String>,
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

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
struct PackageRegistryDoc {
    #[serde(default)]
    packages: Vec<InstalledPackageRecord>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PackageSummary {
    pub app_id: String,
    #[serde(default)]
    pub source_space_hex: Option<String>,
    pub name: LocalizedText,
    pub version: String,
    pub entry: String,
    pub icon_data_url: Option<String>,
    #[serde(default)]
    pub scope: DomainKind,
    pub description: Option<LocalizedText>,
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
    #[serde(default)]
    pub capability_reasons: BTreeMap<String, LocalizedText>,
    pub file_handlers: Vec<FileHandlerSpec>,
    pub services: Vec<ServiceSpec>,
    pub provides: Vec<String>,
    pub units: Vec<UnitSummary>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum UpdateIfNotExpandedOutcome {
    Unchanged(PackageSummary),
    Updated(PackageSummary),
    ReapprovalRequired(PackageSummary),
}

pub(crate) struct ResolvedRunnablePackage {
    pub app_id: String,
    pub source_space: Option<SpaceId>,
    pub source_space_hex: Option<String>,
    pub built_in: bool,
    pub availability: PackageAvailabilityScope,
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
        if rec.is_visible_in_space(&space_hex) && !is_reserved_system_package(&rec.app_id) {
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
    Ok(base.join_validated_segment(&rec.materialized_dir))
}

async fn load_registry(local_fs: &LocalFsBackend) -> Result<PackageRegistryDoc, VfsError> {
    local_fs
        .read_versioned_json(&registry_path()?, "corrupt package registry")
        .await
}

async fn save_registry(
    local_fs: &LocalFsBackend,
    doc: &PackageRegistryDoc,
) -> Result<(), VfsError> {
    local_fs.write_versioned_json(&registry_path()?, doc).await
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
    let capability_reasons = manifest.capability_reasons();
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
        capability_reasons,
        file_handlers: manifest.file_handlers,
        services: manifest.services,
        provides,
        units,
    })
}

fn display_source_path_for_space(
    source_space_hex: &str,
    source_path: &str,
    target_space_hex: &str,
) -> String {
    if source_space_hex == target_space_hex {
        source_path.to_owned()
    } else {
        format!("/spaces/{source_space_hex}{source_path}")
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
    let capability_reasons = latest_manifest.capability_reasons();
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
            &record.source_path,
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
        capability_reasons,
        file_handlers: latest_manifest.file_handlers,
        services: latest_manifest.services,
        provides,
        units,
    }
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
    if rec.manifest.icon.is_empty() {
        return None;
    }
    let pkg_root = pkg_materialized_root(rec).ok()?;
    load_safe_icon_data_url(local_fs, &pkg_root, &rec.manifest.icon).await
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

/// Snapshots the entire package source tree in a SINGLE walk into an immutable `MemoryBackend`,
/// simultaneously verifying `ManagersOnly` write policy along the ancestor chain and all
/// descendants, computing the metadata fingerprint, reading exact verified file versions,
/// and hashing those exact bytes (eliminating TOCTOU between verification and build).
async fn snapshot_verified_source_tree(
    source_backend: Arc<SpaceVfsBackend>,
    app_src: &VfsPath,
    app_id: &str,
) -> Result<
    (
        Arc<MemoryBackend>,
        AppManifest,
        String,
        Option<String>,
        String,
    ),
    VfsError,
> {
    let apps_dir = VfsPath::parse("/apps")?;
    let Some(rel_under_apps) = app_src.strip_prefix(&apps_dir) else {
        return Err(VfsError::PermissionDenied);
    };
    if rel_under_apps.is_root() {
        return Err(VfsError::InvalidPath);
    }

    let mut cur = VfsPath::root();
    let mut root_stat = None;
    for seg in app_src.segments() {
        cur = cur.join_segment(seg)?;
        let st = source_backend.stat(&cur).await?;
        if st.kind != VfsNodeKind::Directory
            || st.write_policy != Some(VfsWritePolicy::ManagersOnly)
        {
            return Err(VfsError::PermissionDenied);
        }
        root_stat = Some(st);
    }
    let root_stat = root_stat.ok_or(VfsError::NotFound)?;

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
        fp_hasher.update(b"spacekernel/app-meta-fp/v1\0");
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
    hasher.update(b"spacekernel/app-tree/v1\0");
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
    let icon_data_url =
        require_valid_package_icon(&*src_mem, &VfsPath::root(), &manifest.icon).await?;
    Ok((src_mem, manifest, source_hash, meta_fp, icon_data_url))
}

pub(crate) async fn inspect_source_package(
    fabric: &Arc<dyn FabricFacade>,
    sys: &SysTree,
    local_fs: &LocalFsBackend,
    target_space: SpaceId,
    source_space_hex: Option<&str>,
    source_path_or_app_id: &str,
) -> Result<PackageSummary, VfsError> {
    let (app_src, app_id) = parse_source_package_path(source_path_or_app_id)?;
    let source_space = match source_space_hex.map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => parse_space_id_hex(raw)?,
        None => target_space,
    };
    let source_hex = hex::encode(source_space.as_bytes());
    let target_hex = hex::encode(target_space.as_bytes());
    let source_backend = Arc::new(SpaceVfsBackend::for_space(Arc::clone(fabric), source_space));
    let builtin_ids = discover_builtin_app_ids(sys).await?;
    let is_builtin_id = builtin_ids.iter().any(|id| id == &app_id);

    if is_reserved_system_package(&app_id) {
        if source_backend.stat(&app_src).await.is_ok() {
            return Err(VfsError::PermissionDenied);
        }
        return if is_builtin_id {
            inspect_builtin_summary(sys, &app_id).await
        } else {
            Err(VfsError::PermissionDenied)
        };
    }

    let registry = load_registry(local_fs).await?;
    let installed = registry
        .packages
        .into_iter()
        .find(|r| r.source_space_hex == source_hex && r.app_id == app_id);

    match snapshot_verified_source_tree(source_backend, &app_src, &app_id).await {
        Ok((_, manifest, source_hash, _, source_icon)) => {
            if let Some(rec) = installed {
                let icon = if source_hash != rec.installed_hash_hex {
                    Some(source_icon)
                } else {
                    load_installed_icon(local_fs, &rec)
                        .await
                        .or(Some(source_icon))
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
                let capability_reasons = manifest.capability_reasons();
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
                    app_id,
                    source_space_hex: Some(source_hex.clone()),
                    name: manifest.name,
                    version: manifest.version,
                    entry: manifest.entry,
                    icon_data_url: Some(source_icon),
                    scope: manifest.scope,
                    description: manifest.description,
                    ui_kit: manifest.ui_kit,
                    launch_type: manifest.launch_type,
                    built_in: false,
                    availability: PackageAvailabilityScope::SpaceScoped,
                    source_path: display_source_path_for_space(
                        &source_hex,
                        app_src.as_str(),
                        &target_hex,
                    ),
                    install_status: PackageInstallStatus::NotInstalled,
                    installed_hash_hex: None,
                    source_hash_hex: Some(source_hash),
                    permission_set_hash_hex: Some(perm_hash),
                    http_hosts,
                    requested_mounts: manifest.requested_mounts,
                    approved_mounts: Vec::new(),
                    requested_capabilities: manifest.capabilities,
                    approved_capabilities: Vec::new(),
                    capability_reasons,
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
pub(crate) async fn install_from_source(
    fabric: &Arc<dyn FabricFacade>,
    _sys: &SysTree,
    local_fs: &LocalFsBackend,
    target_space: SpaceId,
    source_space: SpaceId,
    source_path_or_app_id: &str,
    approved_mounts: Vec<ApprovedMount>,
    approved_capabilities: Vec<String>,
    availability: PackageAvailabilityScope,
    installed_at_ms: u64,
    expected_source_hash_hex: Option<&str>,
) -> Result<PackageSummary, VfsError> {
    let (app_src, app_id) = parse_source_package_path(source_path_or_app_id)?;
    if is_reserved_system_package(&app_id) {
        return Err(VfsError::PermissionDenied);
    }
    let source_hex = hex::encode(source_space.as_bytes());
    let target_hex = hex::encode(target_space.as_bytes());
    let source_backend = Arc::new(SpaceVfsBackend::for_space(Arc::clone(fabric), source_space));

    let (src_mem, manifest, source_hash, meta_fp, _) =
        snapshot_verified_source_tree(source_backend, &app_src, &app_id).await?;
    // Prevent collaborative-Space installs from declaring `scope: "home"` to hijack
    // Personal Space `/files`, `/data`, or `DomainKind::Home` identity/alias guards:
    // a `DomainKind::Home` package may only be installed into Personal Space (and if
    // sourced from a collaborative Space, must be explicitly installed as Global).
    if manifest.scope == DomainKind::Home {
        let actor = fabric
            .local_user()
            .await
            .map_err(crate::vfs::map_fabric_err)?;
        let personal_space = SpaceId::personal(actor);
        if target_space != personal_space {
            return Err(VfsError::PermissionDenied);
        }
        if source_space != personal_space && availability != PackageAvailabilityScope::Global {
            return Err(VfsError::PermissionDenied);
        }
    }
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
    let granted_cap_set = super::manifest::parse_capability_set(
        approved_capabilities
            .iter()
            .map(String::as_str)
            .filter(|c| declared_caps.contains(c)),
    )
    .map_err(|_| VfsError::PermissionDenied)?;
    validate_capability_mutual_exclusion(&granted_cap_set, manifest.scope)
        .map_err(|_| VfsError::PermissionDenied)?;
    let granted_caps: Vec<String> = granted_cap_set.into_iter().map(|c| c.to_key()).collect();

    let base_root = pkg_install_root_hex(&source_hex, &app_id)?;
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
        .any(|u| u.has_own_data_mount().is_some())
    {
        let pkg_ref = PackageRef::domain(source_space.default_domain(), &app_id);
        let data_key = pkg_ref.domain_local_key();
        #[expect(
            clippy::let_underscore_must_use,
            reason = "non-manager users may install locally; manager initializes domain /data root"
        )]
        let _ = ensure_app_data_dir(fabric, target_space.default_domain(), &data_key).await;
    }

    let record = InstalledPackageRecord {
        schema_version: SchemaVersionV1,
        app_id: app_id.clone(),
        source_space_hex: source_hex.clone(),
        source_path: app_src.as_str().to_owned(),
        availability,
        enabled_spaces,
        installed_hash_hex: source_hash.clone(),
        permission_set_hash_hex,
        installed_at_ms,
        manifest: manifest.clone(),
        approved_mounts: source_mounts,
        space_approved_mounts,
        approved_capabilities: granted_caps,
        installed_source_meta_fingerprint: meta_fp,
        materialized_dir: stage_dir_name.clone(),
        cached_icon_data_url: cached_icon.clone(),
    };

    doc.packages
        .retain(|r| !(r.source_space_hex == source_hex && r.app_id == app_id));
    doc.packages.push(record.clone());
    save_registry(local_fs, &doc).await?;
    prune_superseded_pkg_dirs(local_fs, &base_root, &stage_dir_name).await;

    Ok(summary_from_installed(
        &record,
        Some((&manifest, &source_hash)),
        cached_icon,
        &target_hex,
    ))
}

/// Updates an already-installed package from `(source_space, source_path_or_app_id)` strictly when
/// the incoming manifest does NOT expand any capabilities, HTTP hosts, storage grants, or mounts.
/// Any permission expansion returns `ReapprovalRequired(summary)` without mutating local state.
pub(crate) async fn update_if_not_expanded(
    fabric: &Arc<dyn FabricFacade>,
    local_fs: &LocalFsBackend,
    target_space: SpaceId,
    source_space: SpaceId,
    source_path_or_app_id: &str,
    installed_at_ms: u64,
) -> Result<UpdateIfNotExpandedOutcome, VfsError> {
    let (app_src, app_id) = parse_source_package_path(source_path_or_app_id)?;
    if is_reserved_system_package(&app_id) {
        return Err(VfsError::PermissionDenied);
    }
    let source_hex = hex::encode(source_space.as_bytes());
    let target_hex = hex::encode(target_space.as_bytes());
    let mut doc = load_registry(local_fs).await?;
    let existing = doc
        .packages
        .iter()
        .find(|r| r.source_space_hex == source_hex && r.app_id == app_id)
        .cloned()
        .ok_or(VfsError::NotFound)?;
    if app_src.as_str() != existing.source_path {
        return Err(VfsError::Conflict);
    }

    let source_backend = Arc::new(SpaceVfsBackend::for_space(Arc::clone(fabric), source_space));
    let (src_mem, manifest, source_hash, meta_fp, source_icon) =
        snapshot_verified_source_tree(source_backend, &app_src, &app_id).await?;

    if existing.manifest.has_expanded_permissions(&manifest) {
        let summary = summary_from_installed(
            &existing,
            Some((&manifest, &source_hash)),
            Some(source_icon),
            &target_hex,
        );
        return Ok(UpdateIfNotExpandedOutcome::ReapprovalRequired(summary));
    }

    if source_hash == existing.installed_hash_hex {
        let icon = load_installed_icon(local_fs, &existing)
            .await
            .or(Some(source_icon));
        return Ok(UpdateIfNotExpandedOutcome::Unchanged(
            summary_from_installed(
                &existing,
                Some((&manifest, &source_hash)),
                icon,
                &target_hex,
            ),
        ));
    }

    let (out_mem, _) = build_app_sandboxed(src_mem, &VfsPath::root(), &manifest).await?;

    let existing_approved_set = super::manifest::parse_capability_set(
        existing.approved_capabilities.iter().map(String::as_str),
    )
    .map_err(|_| VfsError::PermissionDenied)?;
    let incoming_declared_set =
        super::manifest::parse_capability_set(manifest.capabilities.iter().map(String::as_str))
            .map_err(|_| VfsError::PermissionDenied)?;
    let granted_cap_set: BTreeSet<super::manifest::GrantedCapability> = incoming_declared_set
        .into_iter()
        .filter(|inc| {
            existing_approved_set
                .iter()
                .any(|old| inc.is_covered_by(old))
        })
        .collect();
    validate_capability_mutual_exclusion(&granted_cap_set, manifest.scope)
        .map_err(|_| VfsError::PermissionDenied)?;
    let granted_caps: Vec<String> = granted_cap_set.into_iter().map(|c| c.to_key()).collect();
    let clamped_source_mounts =
        validate_and_clamp_approved_mounts(&manifest.requested_mounts, existing.approved_mounts)?;
    let mut clamped_space_mounts = BTreeMap::new();
    for (sp, mounts) in existing.space_approved_mounts {
        let clamped = validate_and_clamp_approved_mounts(&manifest.requested_mounts, mounts)?;
        if !clamped.is_empty() {
            clamped_space_mounts.insert(sp, clamped);
        }
    }

    let base_root = pkg_install_root_hex(&source_hex, &app_id)?;
    let stage_dir_name = make_unique_stage_dir_name(fabric, &source_hash)?;
    let stage_root = base_root.join_validated_segment(&stage_dir_name);
    write_memory_tree_to_local_staged(&out_mem, local_fs, &stage_root).await?;
    let cached_icon =
        Some(require_valid_package_icon(local_fs, &stage_root, &manifest.icon).await?);

    let empty_mounts: Vec<ApprovedMount> = Vec::new();
    let effective_mounts_for_hash = if target_hex == source_hex {
        &clamped_source_mounts
    } else {
        clamped_space_mounts
            .get(&target_hex)
            .unwrap_or(&empty_mounts)
    };
    let permission_set_hash_hex = manifest.compute_permission_set_hash(
        &source_hash,
        &granted_caps,
        effective_mounts_for_hash,
    );

    let record = InstalledPackageRecord {
        schema_version: SchemaVersionV1,
        app_id: app_id.clone(),
        source_space_hex: source_hex.clone(),
        source_path: app_src.as_str().to_owned(),
        availability: existing.availability,
        enabled_spaces: existing.enabled_spaces,
        installed_hash_hex: source_hash.clone(),
        permission_set_hash_hex,
        installed_at_ms,
        manifest: manifest.clone(),
        approved_mounts: clamped_source_mounts,
        space_approved_mounts: clamped_space_mounts,
        approved_capabilities: granted_caps,
        installed_source_meta_fingerprint: meta_fp,
        materialized_dir: stage_dir_name.clone(),
        cached_icon_data_url: cached_icon.clone(),
    };

    doc.packages
        .retain(|r| !(r.source_space_hex == source_hex && r.app_id == app_id));
    doc.packages.push(record.clone());
    save_registry(local_fs, &doc).await?;
    prune_superseded_pkg_dirs(local_fs, &base_root, &stage_dir_name).await;

    Ok(UpdateIfNotExpandedOutcome::Updated(summary_from_installed(
        &record,
        Some((&manifest, &source_hash)),
        cached_icon,
        &target_hex,
    )))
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
    local_fs: &LocalFsBackend,
    source_space: SpaceId,
    app_id: &str,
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
    Ok(true)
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
        availability: PackageAvailabilityScope::Global,
        manifest,
        approved_mounts: mounts,
        approved_capabilities: caps,
        tree_hash_hex: hash_hex,
        app_backend: sub,
    })
}

pub(crate) async fn resolve_runnable_package(
    sys: &Arc<SysTree>,
    local_fs: &Arc<LocalFsBackend>,
    target_space: SpaceId,
    personal_space: SpaceId,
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
    let pkg_root = pkg_materialized_root(&rec)?;
    let mount_space_hex = if rec.manifest.scope == DomainKind::Home {
        hex::encode(personal_space.as_bytes())
    } else {
        target_hex
    };
    let approved_mounts = rec.approved_mounts_for_space(&mount_space_hex);
    let sub: Arc<dyn VfsBackend> = Arc::new(ReadOnlyBackend::new(Arc::new(SubtreeBackend::new(
        local_fs.clone(),
        pkg_root,
    ))));
    Ok(ResolvedRunnablePackage {
        app_id: rec.app_id,
        source_space: Some(src_space),
        source_space_hex: Some(rec.source_space_hex),
        built_in: false,
        availability: rec.availability,
        manifest: rec.manifest,
        approved_mounts,
        approved_capabilities: rec.approved_capabilities,
        tree_hash_hex: rec.installed_hash_hex,
        app_backend: sub,
    })
}
