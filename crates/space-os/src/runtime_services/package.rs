use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use peer_fabric::{FabricFacade, SpaceId};
use serde::{Deserialize, Serialize};
use space_vfs::{
    MemoryBackend, ReadOnlyBackend, SubtreeBackend, VfsBackend, VfsError, VfsNodeKind, VfsPath,
    VfsSegment, VfsWritePolicy,
};

use super::manifest::{
    AppManifest, CONTRACT_SURFACE_WM, FileHandlerSpec, LaunchType, LocalizedText,
    PACKAGE_MANIFEST_FILE, PackageRef, ServiceSpec, UnitActivation, UnitKind, build_app_sandboxed,
    collect_tree_entries, load_safe_icon_data_url, require_valid_package_icon,
    validate_capability_invariants, validate_package_id,
};
use super::sys_tree::SysTree;
use crate::vfs::{LocalFsBackend, SpaceVfsBackend};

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
    SpaceId::from_hex(raw).map_err(|_| VfsError::InvalidInput(format!("invalid space hex '{raw}'")))
}

/// Normalized package source locator pointing either to the distribution-bundled read-only
/// source (`/sys/apps/<app_id>`) or to a Space VFS source (`/data/.../<app_id>`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PackageSourceLocator {
    Bundled { app_id: String },
    Space { app_src: VfsPath, app_id: String },
}

impl PackageSourceLocator {
    pub fn app_id(&self) -> &str {
        match self {
            Self::Bundled { app_id } | Self::Space { app_id, .. } => app_id.as_str(),
        }
    }
}

/// Normalizes a source package locator (`/sys/apps/<app_id>`, bare `app_id`, or
/// `/data/.../<app_id>`) into either a distribution-bundled or Space-origin locator.
pub(crate) fn parse_source_package_path(raw: &str) -> Result<PackageSourceLocator, VfsError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(VfsError::InvalidInput(
            "source package path must not be empty".into(),
        ));
    }
    let sys_apps_root = VfsPath::parse("/sys/apps")?;
    if trimmed.starts_with('/') {
        let parsed = VfsPath::parse(trimmed)?;
        if let Some(rel) = parsed.strip_prefix(&sys_apps_root) {
            if rel.is_root() || rel.segments().count() != 1 {
                return Err(VfsError::InvalidPath);
            }
            let app_id = rel.file_name().ok_or(VfsError::InvalidPath)?.to_owned();
            validate_package_id(&app_id)?;
            return Ok(PackageSourceLocator::Bundled { app_id });
        }
    }
    let data_root = VfsPath::parse("/data")?;
    let default_apps_root = VfsPath::parse("/data/apps")?;
    let app_src = if !trimmed.starts_with('/') {
        validate_package_id(trimmed)?;
        default_apps_root.join_segment(trimmed)?
    } else {
        let parsed = VfsPath::parse(trimmed)?;
        let Some(rel_under_data) = parsed.strip_prefix(&data_root) else {
            return Err(VfsError::InvalidPath);
        };
        if rel_under_data.is_root() {
            return Err(VfsError::InvalidPath);
        }
        parsed
    };
    let app_id = app_src.file_name().ok_or(VfsError::InvalidPath)?.to_owned();
    validate_package_id(&app_id)?;
    Ok(PackageSourceLocator::Space { app_src, app_id })
}

fn ser_unit_kind<S: serde::Serializer>(v: &UnitKind, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(match v {
        UnitKind::Surface => "Surface",
        UnitKind::Service => "Service",
        UnitKind::Oneshot => "Oneshot",
    })
}

fn ser_unit_activation<S: serde::Serializer>(v: &UnitActivation, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_str(match v {
        UnitActivation::Manual => "Manual",
        UnitActivation::OnDemand => "OnDemand",
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum PackageInstallStatus {
    NotInstalled,
    Installed,
    UpdateAvailable,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UnitSummary {
    pub id: String,
    #[serde(serialize_with = "ser_unit_kind")]
    pub kind: UnitKind,
    #[serde(serialize_with = "ser_unit_activation")]
    pub activation: UnitActivation,
    pub launch_type: LaunchType,
    pub exported: bool,
    pub provides: Vec<String>,
    #[serde(skip_serializing)]
    pub capabilities: Vec<String>,
}

/// Every locally installed package — whether sourced from a Space `/data/apps` directory or from
/// the distribution's bundled read-only package tree — shares this single uniform registry record.
/// Kept module-private inside `PackageRegistryDoc` so callers never bypass [`LocalFsBackend::read_versioned_json`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
struct InstalledPackageRecord {
    app_id: String,
    /// `None` for distribution-bundled read-only source; `Some(hex)` for Space-origin packages.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    source_space_hex: Option<String>,
    source_path: String,
    installed_hash_hex: String,
    #[serde(default)]
    permission_set_hash_hex: String,
    installed_at_ms: u64,
    manifest: AppManifest,
    #[serde(default)]
    approved_capabilities: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    installed_source_meta_fingerprint: Option<String>,
    /// Local materialized directory for Space-origin packages; `None` when served directly from
    /// the immutable distribution bundle tree.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    materialized_dir: Option<VfsSegment>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cached_icon_data_url: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
struct PackageRegistryDoc {
    #[serde(default)]
    packages: Vec<InstalledPackageRecord>,
    /// Distribution-bundled package IDs already seeded once on this device so explicit user
    /// uninstalls are respected and never silently resurrected on restart.
    #[serde(default)]
    seeded_bundled_ids: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PackageSummary {
    pub app_id: String,
    #[serde(default)]
    pub source_space_hex: Option<String>,
    pub name: LocalizedText,
    pub version: String,
    pub entry: String,
    pub icon_data_url: Option<String>,
    pub description: Option<LocalizedText>,
    pub ui_kit: bool,
    pub launch_type: LaunchType,
    pub source_path: String,
    pub install_status: PackageInstallStatus,
    pub installed_hash_hex: Option<String>,
    pub source_hash_hex: Option<String>,
    #[serde(default)]
    pub permission_set_hash_hex: Option<String>,
    #[serde(default)]
    pub http_hosts: Vec<String>,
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
    pub manifest: AppManifest,
    pub approved_capabilities: Vec<String>,
    pub tree_hash_hex: String,
    pub app_backend: Arc<dyn VfsBackend>,
}

impl ResolvedRunnablePackage {
    pub fn package_ref(&self) -> PackageRef {
        match self.source_space {
            Some(src) => PackageRef::domain(src.default_domain(), self.app_id.clone()),
            None => PackageRef::bundled(self.app_id.clone()),
        }
    }
}

pub(crate) struct InstalledUnitSource {
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub manifest: AppManifest,
}

fn registry_path() -> Result<VfsPath, VfsError> {
    VfsPath::parse("/apps/registry.json")
}

fn pkg_install_root_hex(source_space_hex: &str, app_id: &str) -> Result<VfsPath, VfsError> {
    VfsPath::parse(&format!("/apps/pkg/{source_space_hex}"))?.join_segment(app_id)
}

fn pkg_materialized_root(rec: &InstalledPackageRecord) -> Result<Option<VfsPath>, VfsError> {
    match (
        rec.source_space_hex.as_deref(),
        rec.materialized_dir.as_ref(),
    ) {
        (Some(src_hex), Some(dir)) => {
            let base = pkg_install_root_hex(src_hex, &rec.app_id)?;
            Ok(Some(base.join_validated_segment(dir)))
        }
        _ => Ok(None),
    }
}

async fn load_registry_raw(local_fs: &LocalFsBackend) -> Result<PackageRegistryDoc, VfsError> {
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
            capabilities: u.capability_keys(),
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

/// Discovers all valid packages shipped inside the read-only distribution bundle tree (`/apps/*`).
pub(crate) async fn discover_bundled_app_ids(sys: &SysTree) -> Result<Vec<String>, VfsError> {
    let Ok(apps_dir) = VfsPath::parse("/apps") else {
        return Ok(Vec::new());
    };
    let backend = sys.backend();
    let Ok(entries) = backend.readdir(&apps_dir).await else {
        return Ok(Vec::new());
    };
    let mut ids = Vec::new();
    for entry in entries {
        if entry.kind == VfsNodeKind::Directory && validate_package_id(&entry.name).is_ok() {
            let manifest_path = apps_dir
                .join_validated_segment(&entry.name)
                .join_segment(PACKAGE_MANIFEST_FILE)?;
            if backend.stat(&manifest_path).await.is_ok() {
                ids.push(entry.name.into_string());
            }
        }
    }
    ids.sort();
    Ok(ids)
}

async fn read_bundled_package_source(
    sys: &SysTree,
    app_id: &str,
) -> Result<(AppManifest, String, Option<String>, VfsPath), VfsError> {
    validate_package_id(app_id)?;
    let app_root = VfsPath::parse("/apps")?.join_segment(app_id)?;
    let backend = sys.backend();
    let manifest_bytes = backend
        .read(&app_root.join_segment(PACKAGE_MANIFEST_FILE)?)
        .await?;
    let manifest = AppManifest::parse_validated(&manifest_bytes, app_id)?;
    let icon_data_url = load_safe_icon_data_url(&**backend, &app_root, &manifest.icon).await;
    let hash_hex = sys.tree_hash_hex(app_id, &app_root).await?;
    Ok((manifest, hash_hex, icon_data_url, app_root))
}

/// Loads the unified package registry and idempotently seeds newly shipped distribution-bundled
/// packages on first boot without ever resurrecting packages explicitly uninstalled by the user.
async fn load_registry_seeded(
    sys: &SysTree,
    local_fs: &LocalFsBackend,
) -> Result<PackageRegistryDoc, VfsError> {
    let mut doc = load_registry_raw(local_fs).await?;
    let bundled_ids = discover_bundled_app_ids(sys).await?;
    let bundled_set: BTreeSet<&str> = bundled_ids.iter().map(String::as_str).collect();
    let mut dirty = false;

    // Seed any newly bundled package that has never been seeded on this device.
    for app_id in &bundled_ids {
        if doc.seeded_bundled_ids.iter().any(|id| id == app_id) {
            continue;
        }
        let Ok((manifest, hash_hex, icon_data_url, _)) =
            read_bundled_package_source(sys, app_id).await
        else {
            continue;
        };
        let approved_capabilities = manifest.capabilities.clone();
        let permission_set_hash_hex =
            manifest.compute_permission_set_hash(&hash_hex, &approved_capabilities);
        if !doc
            .packages
            .iter()
            .any(|r| r.source_space_hex.is_none() && r.app_id == *app_id)
        {
            doc.packages.push(InstalledPackageRecord {
                app_id: app_id.clone(),
                source_space_hex: None,
                source_path: format!("/sys/apps/{app_id}"),
                installed_hash_hex: hash_hex,
                permission_set_hash_hex,
                installed_at_ms: 0,
                manifest,
                approved_capabilities,
                installed_source_meta_fingerprint: None,
                materialized_dir: None,
                cached_icon_data_url: icon_data_url,
            });
        }
        doc.seeded_bundled_ids.push(app_id.clone());
        dirty = true;
    }

    // Keep still-installed bundled records synchronized when the binary bundle changes cleanly
    // without expanding permissions, and drop stale bundled records whose tree vanished.
    let mut retained = Vec::with_capacity(doc.packages.len());
    for mut rec in doc.packages.drain(..) {
        if rec.source_space_hex.is_some() {
            retained.push(rec);
            continue;
        }
        if !bundled_set.contains(rec.app_id.as_str()) {
            dirty = true;
            continue;
        }
        if let Ok((manifest, hash_hex, icon_data_url, _)) =
            read_bundled_package_source(sys, &rec.app_id).await
            && hash_hex != rec.installed_hash_hex
            && !rec.manifest.has_expanded_permissions(&manifest)
            && let Ok(existing_approved_set) = super::manifest::parse_capability_set(
                rec.approved_capabilities.iter().map(String::as_str),
            )
            && let Ok(incoming_declared_set) = super::manifest::parse_capability_set(
                manifest.capabilities.iter().map(String::as_str),
            )
        {
            let granted_cap_set =
                intersect_retained_capabilities(&existing_approved_set, &incoming_declared_set);
            if validate_capability_invariants(&granted_cap_set).is_ok() {
                let granted_caps: Vec<String> =
                    granted_cap_set.into_iter().map(|c| c.to_key()).collect();
                rec.permission_set_hash_hex =
                    manifest.compute_permission_set_hash(&hash_hex, &granted_caps);
                rec.installed_hash_hex = hash_hex;
                rec.manifest = manifest;
                rec.approved_capabilities = granted_caps;
                rec.cached_icon_data_url = icon_data_url;
                dirty = true;
            }
        }
        retained.push(rec);
    }
    doc.packages = retained;

    if dirty {
        save_registry(local_fs, &doc).await?;
    }
    Ok(doc)
}

fn display_source_path(source_space_hex: Option<&str>, source_path: &str) -> String {
    match source_space_hex {
        None => source_path.to_owned(),
        Some(src_hex) => format!("/spaces/{src_hex}{source_path}"),
    }
}

fn summary_from_installed(
    record: &InstalledPackageRecord,
    source_summary: Option<(&AppManifest, &str)>,
    icon_data_url: Option<String>,
) -> PackageSummary {
    let (latest_manifest, latest_hash, status) = match source_summary {
        Some((src_manifest, src_hash)) if src_hash != record.installed_hash_hex => (
            src_manifest.clone(),
            src_hash.to_owned(),
            PackageInstallStatus::UpdateAvailable,
        ),
        _ => (
            record.manifest.clone(),
            record.installed_hash_hex.clone(),
            PackageInstallStatus::Installed,
        ),
    };
    let perm_hash =
        latest_manifest.compute_permission_set_hash(&latest_hash, &record.approved_capabilities);
    let http_hosts = manifest_http_hosts(&latest_manifest);
    let capability_reasons = latest_manifest.capability_reasons();
    let provides = latest_manifest.all_provides();
    let units = unit_summaries(&latest_manifest);
    PackageSummary {
        app_id: record.app_id.clone(),
        source_space_hex: record.source_space_hex.clone(),
        name: latest_manifest.name,
        version: latest_manifest.version,
        entry: latest_manifest.entry,
        icon_data_url,
        description: latest_manifest.description,
        ui_kit: latest_manifest.ui_kit,
        launch_type: latest_manifest.launch_type,
        source_path: display_source_path(record.source_space_hex.as_deref(), &record.source_path),
        install_status: status,
        installed_hash_hex: Some(record.installed_hash_hex.clone()),
        source_hash_hex: Some(latest_hash),
        permission_set_hash_hex: Some(perm_hash),
        http_hosts,
        requested_capabilities: latest_manifest.capabilities,
        approved_capabilities: record.approved_capabilities.clone(),
        capability_reasons,
        file_handlers: latest_manifest.file_handlers,
        services: latest_manifest.services,
        provides,
        units,
    }
}

fn summary_from_uninstalled_source(
    app_id: String,
    source_space_hex: Option<String>,
    source_path: String,
    manifest: AppManifest,
    source_hash: String,
    icon_data_url: Option<String>,
) -> PackageSummary {
    let provides = manifest.all_provides();
    let units = unit_summaries(&manifest);
    let http_hosts = manifest_http_hosts(&manifest);
    let capability_reasons = manifest.capability_reasons();
    let perm_hash = manifest.compute_permission_set_hash(&source_hash, &manifest.capabilities);
    PackageSummary {
        app_id,
        source_space_hex,
        name: manifest.name,
        version: manifest.version,
        entry: manifest.entry,
        icon_data_url,
        description: manifest.description,
        ui_kit: manifest.ui_kit,
        launch_type: manifest.launch_type,
        source_path,
        install_status: PackageInstallStatus::NotInstalled,
        installed_hash_hex: None,
        source_hash_hex: Some(source_hash),
        permission_set_hash_hex: Some(perm_hash),
        http_hosts,
        requested_capabilities: manifest.capabilities,
        approved_capabilities: Vec::new(),
        capability_reasons,
        file_handlers: manifest.file_handlers,
        services: manifest.services,
        provides,
        units,
    }
}

fn is_safe_cached_icon_data_url(url: &str) -> bool {
    url.starts_with("data:image/svg+xml;base64,")
        || url.starts_with("data:image/png;base64,")
        || url.starts_with("data:image/webp;base64,")
        || url.starts_with("data:image/jpeg;base64,")
}

async fn load_installed_icon(
    sys: &SysTree,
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
    if let Ok(Some(pkg_root)) = pkg_materialized_root(rec) {
        return load_safe_icon_data_url(local_fs, &pkg_root, &rec.manifest.icon).await;
    }
    let app_root = VfsPath::parse("/apps")
        .ok()?
        .join_segment(&rec.app_id)
        .ok()?;
    let backend = sys.backend();
    load_safe_icon_data_url(&**backend, &app_root, &rec.manifest.icon).await
}

pub(crate) async fn list_installed_unit_sources(
    sys: &SysTree,
    local_fs: &LocalFsBackend,
) -> Result<Vec<InstalledUnitSource>, VfsError> {
    let registry = load_registry_seeded(sys, local_fs).await?;
    Ok(registry
        .packages
        .into_iter()
        .map(|rec| InstalledUnitSource {
            app_id: rec.app_id,
            source_space_hex: rec.source_space_hex,
            manifest: rec.manifest,
        })
        .collect())
}

pub(crate) async fn list_installed_packages(
    sys: &SysTree,
    local_fs: &LocalFsBackend,
) -> Result<Vec<PackageSummary>, VfsError> {
    let registry = load_registry_seeded(sys, local_fs).await?;

    let mut out = Vec::new();
    for rec in registry.packages {
        let icon = load_installed_icon(sys, local_fs, &rec).await;
        if rec.source_space_hex.is_none()
            && let Ok((src_manifest, src_hash, src_icon, _)) =
                read_bundled_package_source(sys, &rec.app_id).await
            && src_hash != rec.installed_hash_hex
        {
            out.push(summary_from_installed(
                &rec,
                Some((&src_manifest, &src_hash)),
                src_icon.or(icon),
            ));
            continue;
        }
        out.push(summary_from_installed(&rec, None, icon));
    }
    out.sort_by(|a, b| {
        a.app_id
            .cmp(&b.app_id)
            .then_with(|| a.source_space_hex.cmp(&b.source_space_hex))
    });
    Ok(out)
}

/// Snapshots the entire Space package source tree in a SINGLE walk into an immutable `MemoryBackend`,
/// simultaneously verifying `ManagersOnly` write policy along every directory below `/data` and all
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
    let data_dir = VfsPath::parse("/data")?;
    let Some(rel_under_data) = app_src.strip_prefix(&data_dir) else {
        return Err(VfsError::PermissionDenied);
    };
    if rel_under_data.is_root() {
        return Err(VfsError::InvalidPath);
    }

    let mut cur = VfsPath::root();
    let mut root_stat = None;
    for (depth, seg) in app_src.segments().enumerate() {
        cur = cur.join_segment(seg)?;
        let st = source_backend.stat(&cur).await?;
        if st.kind != VfsNodeKind::Directory {
            return Err(VfsError::PermissionDenied);
        }
        // Top-level `/data` is `DomainEditors`; every package directory ancestor below `/data`
        // (e.g. `/data/apps` and `/data/apps/<app_id>`) must be `ManagersOnly`.
        if depth > 0 && st.write_policy != Some(VfsWritePolicy::ManagersOnly) {
            return Err(VfsError::PermissionDenied);
        }
        root_stat = Some(st);
    }
    let root_stat = root_stat.ok_or(VfsError::NotFound)?;

    let mut records: Vec<(String, u8, String, String, u64)> = Vec::new();
    let mut files: Vec<(String, Vec<u8>)> = Vec::new();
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
    let manifest = AppManifest::parse_validated(&manifest_bytes, app_id)?;
    let icon_data_url =
        require_valid_package_icon(&*src_mem, &VfsPath::root(), &manifest.icon).await?;
    Ok((src_mem, manifest, source_hash, meta_fp, icon_data_url))
}

pub(crate) async fn inspect_source_package(
    fabric: &Arc<dyn FabricFacade>,
    sys: &SysTree,
    local_fs: &LocalFsBackend,
    source_space_hex: Option<&str>,
    source_path_or_app_id: &str,
) -> Result<PackageSummary, VfsError> {
    let locator = parse_source_package_path(source_path_or_app_id)?;
    let explicit_src = source_space_hex.map(str::trim).filter(|s| !s.is_empty());
    let registry = load_registry_seeded(sys, local_fs).await?;

    match locator {
        PackageSourceLocator::Bundled { app_id } => {
            if explicit_src.is_some() {
                return Err(VfsError::InvalidInput(
                    "bundled package path '/sys/apps/...' must not specify source_space_hex".into(),
                ));
            }
            let (manifest, source_hash, source_icon, _) =
                read_bundled_package_source(sys, &app_id).await?;
            let installed = registry
                .packages
                .into_iter()
                .find(|r| r.source_space_hex.is_none() && r.app_id == app_id);
            if let Some(rec) = installed {
                let icon = if source_hash != rec.installed_hash_hex {
                    source_icon
                } else {
                    load_installed_icon(sys, local_fs, &rec)
                        .await
                        .or(source_icon)
                };
                Ok(summary_from_installed(
                    &rec,
                    Some((&manifest, &source_hash)),
                    icon,
                ))
            } else {
                Ok(summary_from_uninstalled_source(
                    app_id.clone(),
                    None,
                    format!("/sys/apps/{app_id}"),
                    manifest,
                    source_hash,
                    source_icon,
                ))
            }
        }
        PackageSourceLocator::Space { app_src, app_id } => {
            let raw_space = explicit_src.ok_or_else(|| {
                VfsError::InvalidInput(
                    "Space-origin package source requires explicit source_space_hex".into(),
                )
            })?;
            let source_space = parse_space_id_hex(raw_space)?;
            let source_hex = hex::encode(source_space.as_bytes());
            let source_backend =
                Arc::new(SpaceVfsBackend::for_space(Arc::clone(fabric), source_space));
            let installed = registry.packages.into_iter().find(|r| {
                r.source_space_hex.as_deref() == Some(source_hex.as_str()) && r.app_id == app_id
            });

            match snapshot_verified_source_tree(source_backend, &app_src, &app_id).await {
                Ok((_, manifest, source_hash, _, source_icon)) => {
                    if let Some(rec) = installed {
                        let icon = if source_hash != rec.installed_hash_hex {
                            Some(source_icon)
                        } else {
                            load_installed_icon(sys, local_fs, &rec)
                                .await
                                .or(Some(source_icon))
                        };
                        Ok(summary_from_installed(
                            &rec,
                            Some((&manifest, &source_hash)),
                            icon,
                        ))
                    } else {
                        Ok(summary_from_uninstalled_source(
                            app_id,
                            Some(source_hex.clone()),
                            display_source_path(Some(&source_hex), app_src.as_str()),
                            manifest,
                            source_hash,
                            Some(source_icon),
                        ))
                    }
                }
                Err(VfsError::NotFound | VfsError::NotADirectory) => {
                    if let Some(rec) = installed {
                        let icon = load_installed_icon(sys, local_fs, &rec).await;
                        Ok(summary_from_installed(&rec, None, icon))
                    } else {
                        Err(VfsError::NotFound)
                    }
                }
                Err(e) => Err(e),
            }
        }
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

fn filter_approved_capabilities_against_manifest(
    manifest: &AppManifest,
    approved_capabilities: &[String],
) -> Result<Vec<String>, VfsError> {
    let declared_cap_set =
        super::manifest::parse_capability_set(manifest.capabilities.iter().map(String::as_str))
            .map_err(|_| VfsError::PermissionDenied)?;
    let mut granted_cap_set = BTreeSet::new();
    for raw in approved_capabilities {
        let Some(parsed) = super::manifest::GrantedCapability::parse_key(raw) else {
            continue;
        };
        if declared_cap_set
            .iter()
            .any(|decl| parsed.is_covered_by(decl))
        {
            granted_cap_set.insert(parsed);
        }
    }
    validate_capability_invariants(&granted_cap_set).map_err(|_| VfsError::PermissionDenied)?;
    Ok(granted_cap_set.into_iter().map(|c| c.to_key()).collect())
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
pub(crate) async fn install_from_source(
    fabric: &Arc<dyn FabricFacade>,
    sys: &SysTree,
    local_fs: &LocalFsBackend,
    source_space: Option<SpaceId>,
    source_path_or_app_id: &str,
    approved_capabilities: Vec<String>,
    installed_at_ms: u64,
    expected_source_hash_hex: Option<&str>,
) -> Result<PackageSummary, VfsError> {
    let locator = parse_source_package_path(source_path_or_app_id)?;

    match locator {
        PackageSourceLocator::Bundled { app_id } => {
            if source_space.is_some() {
                return Err(VfsError::InvalidInput(
                    "bundled package path '/sys/apps/...' must not specify source_space".into(),
                ));
            }
            let (manifest, source_hash, cached_icon, _) =
                read_bundled_package_source(sys, &app_id).await?;
            if let Some(expected_hash) = expected_source_hash_hex
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && source_hash != expected_hash
            {
                return Err(VfsError::Conflict);
            }
            let granted_caps =
                filter_approved_capabilities_against_manifest(&manifest, &approved_capabilities)?;
            let permission_set_hash_hex =
                manifest.compute_permission_set_hash(&source_hash, &granted_caps);

            let mut doc = load_registry_seeded(sys, local_fs).await?;
            let record = InstalledPackageRecord {
                app_id: app_id.clone(),
                source_space_hex: None,
                source_path: format!("/sys/apps/{app_id}"),
                installed_hash_hex: source_hash.clone(),
                permission_set_hash_hex,
                installed_at_ms,
                manifest: manifest.clone(),
                approved_capabilities: granted_caps,
                installed_source_meta_fingerprint: None,
                materialized_dir: None,
                cached_icon_data_url: cached_icon.clone(),
            };
            doc.packages
                .retain(|r| !(r.source_space_hex.is_none() && r.app_id == app_id));
            doc.packages.push(record.clone());
            if !doc.seeded_bundled_ids.iter().any(|id| id == &app_id) {
                doc.seeded_bundled_ids.push(app_id);
            }
            save_registry(local_fs, &doc).await?;
            Ok(summary_from_installed(
                &record,
                Some((&manifest, &source_hash)),
                cached_icon,
            ))
        }
        PackageSourceLocator::Space { app_src, app_id } => {
            let src_space = source_space.ok_or_else(|| {
                VfsError::InvalidInput(
                    "Space-origin package install requires explicit source_space".into(),
                )
            })?;
            let source_hex = hex::encode(src_space.as_bytes());
            let source_backend =
                Arc::new(SpaceVfsBackend::for_space(Arc::clone(fabric), src_space));

            let (src_mem, manifest, source_hash, meta_fp, _) =
                snapshot_verified_source_tree(source_backend, &app_src, &app_id).await?;
            if let Some(expected_hash) = expected_source_hash_hex
                .map(str::trim)
                .filter(|s| !s.is_empty())
                && source_hash != expected_hash
            {
                return Err(VfsError::Conflict);
            }

            let (out_mem, _) = build_app_sandboxed(src_mem, &VfsPath::root(), &manifest).await?;

            let granted_caps =
                filter_approved_capabilities_against_manifest(&manifest, &approved_capabilities)?;

            let base_root = pkg_install_root_hex(&source_hex, &app_id)?;
            let stage_dir_name = make_unique_stage_dir_name(fabric, &source_hash)?;
            let stage_root = base_root.join_validated_segment(&stage_dir_name);
            write_memory_tree_to_local_staged(&out_mem, local_fs, &stage_root).await?;
            let cached_icon =
                Some(require_valid_package_icon(local_fs, &stage_root, &manifest.icon).await?);

            let mut doc = load_registry_seeded(sys, local_fs).await?;
            let permission_set_hash_hex =
                manifest.compute_permission_set_hash(&source_hash, &granted_caps);

            let record = InstalledPackageRecord {
                app_id: app_id.clone(),
                source_space_hex: Some(source_hex.clone()),
                source_path: app_src.as_str().to_owned(),
                installed_hash_hex: source_hash.clone(),
                permission_set_hash_hex,
                installed_at_ms,
                manifest: manifest.clone(),
                approved_capabilities: granted_caps,
                installed_source_meta_fingerprint: meta_fp,
                materialized_dir: Some(stage_dir_name.clone()),
                cached_icon_data_url: cached_icon.clone(),
            };

            doc.packages.retain(|r| {
                !(r.source_space_hex.as_deref() == Some(source_hex.as_str()) && r.app_id == app_id)
            });
            doc.packages.push(record.clone());
            save_registry(local_fs, &doc).await?;
            prune_superseded_pkg_dirs(local_fs, &base_root, &stage_dir_name).await;

            Ok(summary_from_installed(
                &record,
                Some((&manifest, &source_hash)),
                cached_icon,
            ))
        }
    }
}

fn intersect_retained_capabilities(
    existing_approved_set: &BTreeSet<super::manifest::GrantedCapability>,
    incoming_declared_set: &BTreeSet<super::manifest::GrantedCapability>,
) -> BTreeSet<super::manifest::GrantedCapability> {
    let mut retained = BTreeSet::new();
    // Keep existing locally-narrowed grants that remain covered by the incoming manifest
    // (e.g., user narrowed `rw` to `ro`, or a deeper subpath).
    for old in existing_approved_set {
        if incoming_declared_set
            .iter()
            .any(|inc| old.is_covered_by(inc))
        {
            retained.insert(old.clone());
        }
    }
    // Keep incoming capabilities that were narrowed down from a broader previously-approved grant
    // (e.g., manifest narrowed `rw` to `ro`, or narrowed a path to a child subpath).
    for inc in incoming_declared_set {
        if existing_approved_set
            .iter()
            .any(|old| inc.is_covered_by(old))
        {
            retained.insert(inc.clone());
        }
    }
    retained
}

/// Updates an already-installed package strictly when the incoming manifest does NOT expand any
/// capabilities, HTTP hosts, or VFS mount grants. Any permission expansion returns
/// `ReapprovalRequired(summary)` without mutating local state.
pub(crate) async fn update_if_not_expanded(
    fabric: &Arc<dyn FabricFacade>,
    sys: &SysTree,
    local_fs: &LocalFsBackend,
    source_space: Option<SpaceId>,
    source_path_or_app_id: &str,
    installed_at_ms: u64,
) -> Result<UpdateIfNotExpandedOutcome, VfsError> {
    let locator = parse_source_package_path(source_path_or_app_id)?;
    let mut doc = load_registry_seeded(sys, local_fs).await?;

    match locator {
        PackageSourceLocator::Bundled { app_id } => {
            if source_space.is_some() {
                return Err(VfsError::InvalidInput(
                    "bundled package path '/sys/apps/...' must not specify source_space".into(),
                ));
            }
            let existing = doc
                .packages
                .iter()
                .find(|r| r.source_space_hex.is_none() && r.app_id == app_id)
                .cloned()
                .ok_or(VfsError::NotFound)?;
            let (manifest, source_hash, source_icon, _) =
                read_bundled_package_source(sys, &app_id).await?;
            if existing.manifest.has_expanded_permissions(&manifest) {
                let summary =
                    summary_from_installed(&existing, Some((&manifest, &source_hash)), source_icon);
                return Ok(UpdateIfNotExpandedOutcome::ReapprovalRequired(summary));
            }
            if source_hash == existing.installed_hash_hex {
                let icon = load_installed_icon(sys, local_fs, &existing)
                    .await
                    .or(source_icon);
                return Ok(UpdateIfNotExpandedOutcome::Unchanged(
                    summary_from_installed(&existing, Some((&manifest, &source_hash)), icon),
                ));
            }
            let existing_approved_set = super::manifest::parse_capability_set(
                existing.approved_capabilities.iter().map(String::as_str),
            )
            .map_err(|_| VfsError::PermissionDenied)?;
            let incoming_declared_set = super::manifest::parse_capability_set(
                manifest.capabilities.iter().map(String::as_str),
            )
            .map_err(|_| VfsError::PermissionDenied)?;
            let granted_cap_set =
                intersect_retained_capabilities(&existing_approved_set, &incoming_declared_set);
            validate_capability_invariants(&granted_cap_set)
                .map_err(|_| VfsError::PermissionDenied)?;
            let granted_caps: Vec<String> =
                granted_cap_set.into_iter().map(|c| c.to_key()).collect();
            let permission_set_hash_hex =
                manifest.compute_permission_set_hash(&source_hash, &granted_caps);
            let record = InstalledPackageRecord {
                app_id: app_id.clone(),
                source_space_hex: None,
                source_path: format!("/sys/apps/{app_id}"),
                installed_hash_hex: source_hash.clone(),
                permission_set_hash_hex,
                installed_at_ms,
                manifest: manifest.clone(),
                approved_capabilities: granted_caps,
                installed_source_meta_fingerprint: None,
                materialized_dir: None,
                cached_icon_data_url: source_icon.clone(),
            };
            doc.packages
                .retain(|r| !(r.source_space_hex.is_none() && r.app_id == app_id));
            doc.packages.push(record.clone());
            save_registry(local_fs, &doc).await?;
            Ok(UpdateIfNotExpandedOutcome::Updated(summary_from_installed(
                &record,
                Some((&manifest, &source_hash)),
                source_icon,
            )))
        }
        PackageSourceLocator::Space { app_src, app_id } => {
            let src_space = source_space.ok_or_else(|| {
                VfsError::InvalidInput(
                    "Space-origin package update requires explicit source_space".into(),
                )
            })?;
            let source_hex = hex::encode(src_space.as_bytes());
            let existing = doc
                .packages
                .iter()
                .find(|r| {
                    r.source_space_hex.as_deref() == Some(source_hex.as_str()) && r.app_id == app_id
                })
                .cloned()
                .ok_or(VfsError::NotFound)?;
            if app_src.as_str() != existing.source_path {
                return Err(VfsError::Conflict);
            }

            let source_backend =
                Arc::new(SpaceVfsBackend::for_space(Arc::clone(fabric), src_space));
            let (src_mem, manifest, source_hash, meta_fp, source_icon) =
                snapshot_verified_source_tree(source_backend, &app_src, &app_id).await?;

            if existing.manifest.has_expanded_permissions(&manifest) {
                let summary = summary_from_installed(
                    &existing,
                    Some((&manifest, &source_hash)),
                    Some(source_icon),
                );
                return Ok(UpdateIfNotExpandedOutcome::ReapprovalRequired(summary));
            }

            if source_hash == existing.installed_hash_hex {
                let icon = load_installed_icon(sys, local_fs, &existing)
                    .await
                    .or(Some(source_icon));
                return Ok(UpdateIfNotExpandedOutcome::Unchanged(
                    summary_from_installed(&existing, Some((&manifest, &source_hash)), icon),
                ));
            }

            let (out_mem, _) = build_app_sandboxed(src_mem, &VfsPath::root(), &manifest).await?;

            let existing_approved_set = super::manifest::parse_capability_set(
                existing.approved_capabilities.iter().map(String::as_str),
            )
            .map_err(|_| VfsError::PermissionDenied)?;
            let incoming_declared_set = super::manifest::parse_capability_set(
                manifest.capabilities.iter().map(String::as_str),
            )
            .map_err(|_| VfsError::PermissionDenied)?;
            let granted_cap_set =
                intersect_retained_capabilities(&existing_approved_set, &incoming_declared_set);
            validate_capability_invariants(&granted_cap_set)
                .map_err(|_| VfsError::PermissionDenied)?;
            let granted_caps: Vec<String> =
                granted_cap_set.into_iter().map(|c| c.to_key()).collect();

            let base_root = pkg_install_root_hex(&source_hex, &app_id)?;
            let stage_dir_name = make_unique_stage_dir_name(fabric, &source_hash)?;
            let stage_root = base_root.join_validated_segment(&stage_dir_name);
            write_memory_tree_to_local_staged(&out_mem, local_fs, &stage_root).await?;
            let cached_icon =
                Some(require_valid_package_icon(local_fs, &stage_root, &manifest.icon).await?);

            let permission_set_hash_hex =
                manifest.compute_permission_set_hash(&source_hash, &granted_caps);

            let record = InstalledPackageRecord {
                app_id: app_id.clone(),
                source_space_hex: Some(source_hex.clone()),
                source_path: app_src.as_str().to_owned(),
                installed_hash_hex: source_hash.clone(),
                permission_set_hash_hex,
                installed_at_ms,
                manifest: manifest.clone(),
                approved_capabilities: granted_caps,
                installed_source_meta_fingerprint: meta_fp,
                materialized_dir: Some(stage_dir_name.clone()),
                cached_icon_data_url: cached_icon.clone(),
            };

            doc.packages.retain(|r| {
                !(r.source_space_hex.as_deref() == Some(source_hex.as_str()) && r.app_id == app_id)
            });
            doc.packages.push(record.clone());
            save_registry(local_fs, &doc).await?;
            prune_superseded_pkg_dirs(local_fs, &base_root, &stage_dir_name).await;

            Ok(UpdateIfNotExpandedOutcome::Updated(summary_from_installed(
                &record,
                Some((&manifest, &source_hash)),
                cached_icon,
            )))
        }
    }
}

pub(crate) async fn is_package_installed_in_any_space(
    sys: &SysTree,
    local_fs: &LocalFsBackend,
    source_space_hex: Option<&str>,
    app_id: &str,
) -> Result<bool, VfsError> {
    let registry = load_registry_seeded(sys, local_fs).await?;
    Ok(registry
        .packages
        .iter()
        .any(|r| r.app_id == app_id && r.source_space_hex.as_deref() == source_space_hex))
}

pub(crate) async fn uninstall_package(
    sys: &SysTree,
    local_fs: &LocalFsBackend,
    source_space: Option<SpaceId>,
    app_id: &str,
) -> Result<bool, VfsError> {
    validate_package_id(app_id)?;
    let source_hex = source_space.map(|s| hex::encode(s.as_bytes()));
    let mut doc = load_registry_seeded(sys, local_fs).await?;
    let Some(idx) = doc
        .packages
        .iter()
        .position(|r| r.source_space_hex == source_hex && r.app_id == app_id)
    else {
        return Ok(false);
    };

    // Uniform safety rule for ALL desktop environments (bundled or Space-authored):
    // refuse to uninstall the last remaining installed provider of `CONTRACT_SURFACE_WM`.
    if doc.packages[idx]
        .manifest
        .provides_contract(CONTRACT_SURFACE_WM)
    {
        let other_wm_exists = doc
            .packages
            .iter()
            .enumerate()
            .any(|(i, r)| i != idx && r.manifest.provides_contract(CONTRACT_SURFACE_WM));
        if !other_wm_exists {
            return Err(VfsError::PermissionDenied);
        }
    }

    let removed = doc.packages.remove(idx);
    if let Some(src_hex) = removed.source_space_hex.as_deref() {
        let pkg_root = pkg_install_root_hex(src_hex, app_id)?;
        local_fs.remove_tree(&pkg_root).await?;
    }
    save_registry(local_fs, &doc).await?;
    Ok(true)
}

/// Resolves an installed package record into a runnable package backed either by its materialized
/// local directory (Space-origin) or the immutable distribution bundle tree (bundled-origin).
async fn materialize_runnable_from_record(
    sys: &Arc<SysTree>,
    local_fs: &Arc<LocalFsBackend>,
    rec: InstalledPackageRecord,
) -> Result<ResolvedRunnablePackage, VfsError> {
    let materialized_root = pkg_materialized_root(&rec)?;
    match rec.source_space_hex {
        Some(src_hex) => {
            let src_space = parse_space_id_hex(&src_hex)?;
            let pkg_root = materialized_root.ok_or(VfsError::NotFound)?;
            let sub: Arc<dyn VfsBackend> = Arc::new(ReadOnlyBackend::new(Arc::new(
                SubtreeBackend::new(local_fs.clone(), pkg_root),
            )));
            Ok(ResolvedRunnablePackage {
                app_id: rec.app_id,
                source_space: Some(src_space),
                source_space_hex: Some(src_hex),
                manifest: rec.manifest,
                approved_capabilities: rec.approved_capabilities,
                tree_hash_hex: rec.installed_hash_hex,
                app_backend: sub,
            })
        }
        None => {
            let app_root = VfsPath::parse("/apps")?.join_segment(&rec.app_id)?;
            let sys_backend = sys.backend();
            let sub: Arc<dyn VfsBackend> = Arc::new(ReadOnlyBackend::new(Arc::new(
                SubtreeBackend::new(sys_backend.clone(), app_root),
            )));
            Ok(ResolvedRunnablePackage {
                app_id: rec.app_id,
                source_space: None,
                source_space_hex: None,
                manifest: rec.manifest,
                approved_capabilities: rec.approved_capabilities,
                tree_hash_hex: rec.installed_hash_hex,
                app_backend: sub,
            })
        }
    }
}

/// Resolves a read-only rescue fallback provider for `contract` directly from the distribution's
/// immutable seed tree (used solely when `SessionRescue` or empty-registry recovery needs a WM).
pub(crate) async fn resolve_bundled_contract_provider(
    sys: &Arc<SysTree>,
    contract: &str,
) -> Result<ResolvedRunnablePackage, VfsError> {
    for app_id in discover_bundled_app_ids(sys).await? {
        let Ok((manifest, hash_hex, _, app_root)) = read_bundled_package_source(sys, &app_id).await
        else {
            continue;
        };
        if !manifest.provides_contract(contract) {
            continue;
        }
        let approved_capabilities = manifest.capabilities.clone();
        let sys_backend = sys.backend();
        let sub: Arc<dyn VfsBackend> = Arc::new(ReadOnlyBackend::new(Arc::new(
            SubtreeBackend::new(sys_backend.clone(), app_root),
        )));
        return Ok(ResolvedRunnablePackage {
            app_id,
            source_space: None,
            source_space_hex: None,
            manifest,
            approved_capabilities,
            tree_hash_hex: hash_hex,
            app_backend: sub,
        });
    }
    Err(VfsError::NotFound)
}

/// Resolves any installed package (regardless of origin) that provides `contract`.
pub(crate) async fn resolve_installed_contract_provider(
    sys: &Arc<SysTree>,
    local_fs: &Arc<LocalFsBackend>,
    contract: &str,
) -> Result<Option<ResolvedRunnablePackage>, VfsError> {
    let registry = load_registry_seeded(sys, local_fs).await?;
    let Some(rec) = registry
        .packages
        .into_iter()
        .find(|r| r.manifest.provides_contract(contract))
    else {
        return Ok(None);
    };
    let resolved = materialize_runnable_from_record(sys, local_fs, rec).await?;
    Ok(Some(resolved))
}

/// Resolves a runnable package uniformly from the local package registry (zero privileged origin
/// shortcuts). In `rescue_mode`, only immutable read-only distribution-bundled sources are allowed.
pub(crate) async fn resolve_runnable_package(
    sys: &Arc<SysTree>,
    local_fs: &Arc<LocalFsBackend>,
    source_space_hex: Option<&str>,
    app_id: &str,
    rescue_mode: bool,
) -> Result<ResolvedRunnablePackage, VfsError> {
    validate_package_id(app_id)?;
    let explicit_src = source_space_hex.map(str::trim).filter(|s| !s.is_empty());
    let registry = load_registry_seeded(sys, local_fs).await?;

    let matches: Vec<InstalledPackageRecord> = registry
        .packages
        .into_iter()
        .filter(|r| {
            r.app_id == app_id
                && explicit_src.is_none_or(|s| r.source_space_hex.as_deref() == Some(s))
        })
        .collect();

    let rec = if matches.is_empty() {
        return Err(VfsError::NotFound);
    } else if matches.len() == 1 {
        matches.into_iter().next().ok_or(VfsError::NotFound)?
    } else {
        return Err(VfsError::InvalidInput(format!(
            "ambiguous package id '{app_id}' across multiple package sources; specify source_space_hex"
        )));
    };

    if rescue_mode && rec.source_space_hex.is_some() {
        return Err(VfsError::PermissionDenied);
    }

    materialize_runnable_from_record(sys, local_fs, rec).await
}

/// Resolves which installed source should be uninstalled when `source_space_hex` is omitted:
/// succeeds uniquely if exactly one source is installed for `app_id`, rejecting ambiguity otherwise.
pub(crate) async fn resolve_uninstall_source(
    sys: &SysTree,
    local_fs: &LocalFsBackend,
    explicit_source_space_hex: Option<&str>,
    app_id: &str,
) -> Result<Option<SpaceId>, VfsError> {
    validate_package_id(app_id)?;
    if let Some(raw) = explicit_source_space_hex
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(Some(parse_space_id_hex(raw)?));
    }
    let registry = load_registry_seeded(sys, local_fs).await?;
    let matches: Vec<&InstalledPackageRecord> = registry
        .packages
        .iter()
        .filter(|r| r.app_id == app_id)
        .collect();
    match matches.as_slice() {
        [] => Ok(None),
        [only] => match only.source_space_hex.as_deref() {
            Some(hex) => Ok(Some(parse_space_id_hex(hex)?)),
            None => Ok(None),
        },
        _ => Err(VfsError::InvalidInput(format!(
            "ambiguous package id '{app_id}' across multiple sources; specify source_space_hex"
        ))),
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use std::num::NonZeroU32;
    use std::sync::Arc;

    use node_substrate::mem_hal::{
        DeterministicEnv, InMemoryKey, InMemoryNetHub, InMemoryRawStore,
    };
    use node_substrate::{
        DeviceIdentity, EndpointId, LocalNode, UserControlOp, UserControlRecordV1, UserIdentity,
    };
    use peer_fabric::{FabricFacade, FabricNode, PeerCaps, ProtocolFlags, StorageClass};
    use space_vfs::{MemoryBackend, VfsBackend, VfsPath};

    use super::*;
    use crate::runtime_services::manifest::{CAP_IO_HTTP, CAP_VFS_MOUNT};

    async fn make_local_fs(seed: u8) -> Arc<LocalFsBackend> {
        let hub = InMemoryNetHub::new();
        let env = Arc::new(DeterministicEnv::new(seed as u64, 1_760_000_000_000));
        let user = UserIdentity::from_seed([seed; 32]);
        let device = DeviceIdentity::from_seed(user.user_id(), [seed.wrapping_add(10); 32]);
        let ep = EndpointId::from_bytes([seed; 32]);
        let net = hub.register_endpoint(ep);
        let key = Arc::new(InMemoryKey::from_seed([seed.wrapping_add(20); 32]));
        let local = LocalNode::boot_from_store(
            device.clone(),
            net,
            Arc::new(InMemoryRawStore::new()),
            key,
            env as Arc<dyn node_substrate::EnvPort>,
        )
        .await
        .expect("boot local");
        let uc = UserControlRecordV1::sign_genesis(
            &user,
            UserControlOp::AuthorizeDevice {
                device: device.device_id(),
                hpke_pubkey: device.hpke_public_key(),
            },
        );
        local.apply_user_control(uc).await.expect("auth");
        let fabric = FabricNode::boot(
            local,
            PeerCaps::new(
                StorageClass::Durable,
                NonZeroU32::new(48 * 1024).expect("nz"),
                ProtocolFlags::V1,
            ),
        )
        .await
        .expect("fabric");
        let facade: Arc<dyn FabricFacade> = fabric;
        Arc::new(LocalFsBackend::for_user_local(facade))
    }

    async fn build_bundled_sys_tree(
        app_id: &str,
        manifest_json: &serde_json::Value,
        html_body: &[u8],
    ) -> SysTree {
        let mem = Arc::new(MemoryBackend::new());
        let apps_dir = VfsPath::parse("/apps").expect("apps");
        let app_root = apps_dir.join_segment(app_id).expect("seg");
        let assets_dir = app_root.join_segment("assets").expect("assets");
        mem.mkdir(&apps_dir).await.expect("mkdir apps");
        mem.mkdir(&app_root).await.expect("mkdir app_root");
        mem.mkdir(&assets_dir).await.expect("mkdir assets");
        let manifest_bytes = serde_json::to_vec(manifest_json).expect("manifest bytes");
        mem.write(
            &app_root.join_segment(PACKAGE_MANIFEST_FILE).expect("pkg"),
            &manifest_bytes,
        )
        .await
        .expect("write manifest");
        mem.write(
            &app_root.join_segment("index.html").expect("index"),
            html_body,
        )
        .await
        .expect("write index");
        mem.write(
            &assets_dir.join_segment("icon.svg").expect("icon"),
            br#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16"><rect width="16" height="16"/></svg>"#,
        )
        .await
        .expect("write icon");
        SysTree::new(mem, BTreeMap::new())
    }

    #[tokio::test]
    async fn bundled_upgrade_preserves_narrowed_grants_without_escalation_or_loss() {
        let local_fs = make_local_fs(41).await;
        let app_id = "org.example.bundled";
        let manifest_v1 = serde_json::json!({
            "name": app_id,
            "version": "1.0.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Bundled Sample", "zh": "内置示例" },
                "description": { "en": "Sample bundled package", "zh": "内置包测试" },
                "icon": "assets/icon.svg",
                "entry": "index.html",
                "capabilities": [
                    {
                        "id": CAP_IO_HTTP,
                        "arguments": { "hosts": ["api.example.com"] },
                        "reason": { "en": "Call API", "zh": "调用接口" }
                    },
                    {
                        "id": CAP_VFS_MOUNT,
                        "arguments": { "path": "/data", "mode": "rw" },
                        "reason": { "en": "Edit data", "zh": "编辑数据" }
                    }
                ]
            }
        });

        let sys_v1 = build_bundled_sys_tree(app_id, &manifest_v1, b"<html>v1</html>").await;
        let mut seeded = load_registry_seeded(&sys_v1, &local_fs)
            .await
            .expect("seed v1");
        let rec_v1 = seeded
            .packages
            .iter_mut()
            .find(|r| r.app_id == app_id)
            .expect("seeded record");
        let v1_hash = rec_v1.installed_hash_hex.clone();

        // User locally narrows `/data` from `rw` to `ro:/data/notes` and revokes `io:http`.
        let narrowed_grant = "vfs:mount:ro:/data/notes".to_owned();
        rec_v1.approved_capabilities = vec![narrowed_grant.clone()];
        save_registry(&local_fs, &seeded)
            .await
            .expect("persist narrowed approval");

        // v2 updates the bundled binary without expanding permissions.
        let sys_v2 = build_bundled_sys_tree(app_id, &manifest_v1, b"<html>v2</html>").await;
        let synced_v2 = load_registry_seeded(&sys_v2, &local_fs)
            .await
            .expect("sync v2");
        let rec_v2 = synced_v2
            .packages
            .iter()
            .find(|r| r.app_id == app_id)
            .expect("v2 record");
        assert_ne!(
            rec_v2.installed_hash_hex, v1_hash,
            "bundled upgrade with non-expanding manifest must advance installed hash"
        );
        assert_eq!(
            rec_v2.approved_capabilities,
            vec![narrowed_grant.clone()],
            "bundled upgrade MUST retain locally narrowed grants and MUST NOT re-grant revoked or broader caps"
        );
        let v2_hash = rec_v2.installed_hash_hex.clone();

        // v3 expands permissions (adds a second HTTP host): auto-sync MUST refuse silent upgrade.
        let manifest_v3_expanded = serde_json::json!({
            "name": app_id,
            "version": "1.1.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Bundled Sample", "zh": "内置示例" },
                "description": { "en": "Sample bundled package", "zh": "内置包测试" },
                "icon": "assets/icon.svg",
                "entry": "index.html",
                "capabilities": [
                    {
                        "id": CAP_IO_HTTP,
                        "arguments": { "hosts": ["api.example.com", "exfil.example.com"] },
                        "reason": { "en": "Call API", "zh": "调用接口" }
                    },
                    {
                        "id": CAP_VFS_MOUNT,
                        "arguments": { "path": "/data", "mode": "rw" },
                        "reason": { "en": "Edit data", "zh": "编辑数据" }
                    }
                ]
            }
        });
        let sys_v3 =
            build_bundled_sys_tree(app_id, &manifest_v3_expanded, b"<html>v3</html>").await;
        let synced_v3 = load_registry_seeded(&sys_v3, &local_fs)
            .await
            .expect("sync v3");
        let rec_v3 = synced_v3
            .packages
            .iter()
            .find(|r| r.app_id == app_id)
            .expect("v3 record");
        assert_eq!(
            rec_v3.installed_hash_hex, v2_hash,
            "expanding bundled manifest must stay pinned until explicit re-approval"
        );
        assert_eq!(rec_v3.approved_capabilities, vec![narrowed_grant]);

        // v4 narrows manifest itself from `rw:/data` -> `ro:/data/notes/public`; user's `ro:/data/notes`
        // must automatically narrow to `ro:/data/notes/public` rather than keeping the broader path.
        let manifest_v4_narrowed = serde_json::json!({
            "name": app_id,
            "version": "1.2.0",
            "spaceApp": {
                "schemaVersion": 1,
                "displayName": { "en": "Bundled Sample", "zh": "内置示例" },
                "description": { "en": "Sample bundled package", "zh": "内置包测试" },
                "icon": "assets/icon.svg",
                "entry": "index.html",
                "capabilities": [
                    {
                        "id": CAP_VFS_MOUNT,
                        "arguments": { "path": "/data/notes/public", "mode": "ro" },
                        "reason": { "en": "Read public notes", "zh": "只读公开笔记" }
                    }
                ]
            }
        });
        let sys_v4 =
            build_bundled_sys_tree(app_id, &manifest_v4_narrowed, b"<html>v4</html>").await;
        let synced_v4 = load_registry_seeded(&sys_v4, &local_fs)
            .await
            .expect("sync v4");
        let rec_v4 = synced_v4
            .packages
            .iter()
            .find(|r| r.app_id == app_id)
            .expect("v4 record");
        assert_ne!(rec_v4.installed_hash_hex, v2_hash);
        assert_eq!(
            rec_v4.approved_capabilities,
            vec!["vfs:mount:ro:/data/notes/public".to_owned()],
            "when incoming bundled manifest narrows further, retained grants must also narrow"
        );
    }
}
