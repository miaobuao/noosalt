use std::collections::BTreeMap;

use peer_fabric::SpaceId;
use space_fs::FsError;

use super::{
    PackageInstallOutcome, PackageUninstallOutcome, PackageUpdateOutcome, ProcessManager,
    ResolvedUserlandProvider, space_binding_from_info,
};
use crate::fs::map_fabric_err;
use crate::runtime_services::bindings::{
    BindingEntry, BindingMatchKind, BindingScope, clear_binding, is_local_only_binding,
    list_bindings, normalize_binding_key, purge_all_space_bindings_for_package,
    purge_global_bindings_for_package, resolve_contract_binding, set_binding,
};
use crate::runtime_services::grants::{SpaceBinding, SubjectKey};
use crate::runtime_services::manifest::{
    FsGrant, GrantedCapability, KernelContract, PackageRef, SpaceMountGrant, UnitKind, UnitSubject,
    validate_package_id,
};
use crate::runtime_services::model::{
    ServiceProviderCandidateInfo, SpaceMountBindingInput, UnitKindInfo,
};
use crate::runtime_services::package::{
    PackageSourceLocator, PackageSummary, UpdateIfNotExpandedOutcome, inspect_source_package,
    install_from_source, is_package_installed_in_any_space, list_installed_packages,
    list_installed_unit_sources, parse_source_package_path, parse_space_id_hex,
    resolve_uninstall_source, uninstall_package, update_if_not_expanded,
};
use crate::runtime_services::sys_views::SysWatchTopic;

impl ProcessManager {
    pub async fn list_installed_packages_for_pid(
        &self,
        pid: u64,
    ) -> Result<Vec<PackageSummary>, FsError> {
        let proc_ref = self.process(pid)?;
        if !(proc_ref.has_kernel_contract(KernelContract::Wm) || proc_ref.has_pkg_read()) {
            return Err(FsError::PermissionDenied);
        }
        self.list_installed_packages().await
    }

    pub(super) async fn list_installed_unlocked(&self) -> Result<Vec<PackageSummary>, FsError> {
        list_installed_packages(&self.sys, &self.local_fs).await
    }

    pub async fn list_installed_packages(&self) -> Result<Vec<PackageSummary>, FsError> {
        let _guard = self.registry_lock.lock().await;
        self.list_installed_unlocked().await
    }

    pub async fn inspect_source_package(
        &self,
        source_space_hex: Option<&str>,
        source_path: &str,
    ) -> Result<PackageSummary, FsError> {
        let _guard = self.registry_lock.lock().await;
        inspect_source_package(
            &self.fabric,
            &self.sys,
            &self.local_fs,
            source_space_hex,
            source_path,
        )
        .await
    }

    pub async fn inspect_source_package_for_pid(
        &self,
        pid: u64,
        source_space_hex: Option<&str>,
        source_path: &str,
    ) -> Result<PackageSummary, FsError> {
        let proc_ref = self.ensure_pkg_read(pid)?;
        let locator = parse_source_package_path(source_path)?;
        if let Some(raw_src) = source_space_hex.map(str::trim).filter(|s| !s.is_empty()) {
            let src_space = parse_space_id_hex(raw_src)?;
            let has_path_mount = match &locator {
                PackageSourceLocator::Space { app_src, .. } => {
                    proc_ref.has_fs_mount(app_src, false)
                }
                PackageSourceLocator::Bundled { .. } => false,
            };
            if !proc_ref.has_domain_mount(src_space.default_domain(), false)
                && !has_path_mount
                && !proc_ref.has_pkg_manage()
            {
                return Err(FsError::PermissionDenied);
            }
        }
        self.inspect_source_package(source_space_hex, source_path)
            .await
    }

    pub async fn install_from_source(
        &self,
        source_space: Option<SpaceId>,
        source_path: &str,
        approved_capabilities: Vec<String>,
        space_bindings: Vec<SpaceMountBindingInput>,
        installed_at_ms: u64,
    ) -> Result<PackageInstallOutcome, FsError> {
        Box::pin(self.install_from_source_checked(
            source_space,
            source_path,
            approved_capabilities,
            space_bindings,
            installed_at_ms,
            None,
        ))
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit API/protocol parameters match bridge or workflow call contract"
    )]
    pub async fn install_from_source_checked(
        &self,
        source_space: Option<SpaceId>,
        source_path: &str,
        approved_capabilities: Vec<String>,
        space_bindings: Vec<SpaceMountBindingInput>,
        installed_at_ms: u64,
        expected_source_hash_hex: Option<&str>,
    ) -> Result<PackageInstallOutcome, FsError> {
        let locator = parse_source_package_path(source_path)?;
        let app_id = locator.app_id().to_owned();
        let resolved_src_space = match locator {
            PackageSourceLocator::Bundled { .. } => {
                if source_space.is_some() {
                    return Err(FsError::InvalidInput(
                        "bundled package path '/sys/apps/...' must not specify source_space".into(),
                    ));
                }
                None
            }
            PackageSourceLocator::Space { .. } => Some(source_space.ok_or_else(|| {
                FsError::InvalidInput(
                    "Space-origin package install requires explicit source_space".into(),
                )
            })?),
        };
        let mut parsed_bindings: BTreeMap<SpaceMountGrant, SpaceBinding> = BTreeMap::new();
        for item in &space_bindings {
            let cap = GrantedCapability::parse_key(&item.capability_key).ok_or_else(|| {
                FsError::InvalidInput(format!(
                    "invalid space binding capability '{}'",
                    item.capability_key
                ))
            })?;
            let GrantedCapability::Fs(FsGrant::Space(mount)) = cap else {
                return Err(FsError::InvalidInput(format!(
                    "space binding target '{}' is not a fs:mount capability",
                    item.capability_key
                )));
            };
            parsed_bindings.insert(mount, space_binding_from_info(&item.binding)?);
        }
        let _guard = self.registry_lock.lock().await;
        let summary = Box::pin(install_from_source(
            &self.fabric,
            &self.sys,
            &self.local_fs,
            resolved_src_space,
            source_path,
            approved_capabilities,
            installed_at_ms,
            expected_source_hash_hex,
        ))
        .await?;
        if !parsed_bindings.is_empty() {
            let actor = self.fabric.local_user().await.map_err(map_fabric_err)?;
            let pkg_ref = match resolved_src_space {
                Some(sp) => PackageRef::domain(sp.default_domain(), &app_id),
                None => PackageRef::bundled(&app_id),
            };
            for unit in &summary.units {
                let mut unit_bindings = BTreeMap::new();
                for cap_str in &unit.capabilities {
                    if let Some(GrantedCapability::Fs(FsGrant::Space(mount))) =
                        GrantedCapability::parse_key(cap_str)
                        && let Some(binding) = parsed_bindings.get(&mount)
                    {
                        unit_bindings.insert(mount, binding.clone());
                    }
                }
                if !unit_bindings.is_empty() {
                    let subject = SubjectKey::from_unit_subject(&UnitSubject {
                        actor,
                        package_ref: pkg_ref.clone(),
                        unit_id: unit.id.clone(),
                    });
                    self.grants
                        .set_initial_space_bindings(&subject, &unit_bindings)
                        .await?;
                }
            }
        }
        let killed_pids = self.kill_processes_for_package(resolved_src_space, &app_id)?;
        self.notify_sys_topic(SysWatchTopic::Packages);
        Ok(PackageInstallOutcome {
            summary,
            killed_pids,
        })
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit API/protocol parameters match bridge or workflow call contract"
    )]
    pub async fn install_from_source_for_pid(
        &self,
        pid: u64,
        source_space_hex: Option<&str>,
        source_path: &str,
        approved_capabilities: Vec<String>,
        space_bindings: Vec<SpaceMountBindingInput>,
        installed_at_ms: u64,
        expected_source_hash_hex: Option<&str>,
    ) -> Result<PackageInstallOutcome, FsError> {
        let _ = self.ensure_pkg_manage(pid)?;
        let source_space = match source_space_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(parse_space_id_hex(raw)?),
            None => None,
        };
        Box::pin(self.install_from_source_checked(
            source_space,
            source_path,
            approved_capabilities,
            space_bindings,
            installed_at_ms,
            expected_source_hash_hex,
        ))
        .await
    }

    pub async fn update_if_not_expanded(
        &self,
        source_space: Option<SpaceId>,
        source_path: &str,
        installed_at_ms: u64,
    ) -> Result<PackageUpdateOutcome, FsError> {
        let locator = parse_source_package_path(source_path)?;
        let app_id = locator.app_id().to_owned();
        let resolved_src_space = match locator {
            PackageSourceLocator::Bundled { .. } => {
                if source_space.is_some() {
                    return Err(FsError::InvalidInput(
                        "bundled package path '/sys/apps/...' must not specify source_space".into(),
                    ));
                }
                None
            }
            PackageSourceLocator::Space { .. } => Some(source_space.ok_or_else(|| {
                FsError::InvalidInput(
                    "Space-origin package update requires explicit source_space".into(),
                )
            })?),
        };
        let _guard = self.registry_lock.lock().await;
        let outcome = Box::pin(update_if_not_expanded(
            &self.fabric,
            &self.sys,
            &self.local_fs,
            resolved_src_space,
            source_path,
            installed_at_ms,
        ))
        .await?;
        let killed_pids = match &outcome {
            UpdateIfNotExpandedOutcome::Updated(_) => {
                self.notify_sys_topic(SysWatchTopic::Packages);
                self.kill_processes_for_package(resolved_src_space, &app_id)?
            }
            UpdateIfNotExpandedOutcome::Unchanged(_)
            | UpdateIfNotExpandedOutcome::ReapprovalRequired(_) => Vec::new(),
        };
        Ok(PackageUpdateOutcome {
            outcome,
            killed_pids,
        })
    }

    pub async fn update_if_not_expanded_for_pid(
        &self,
        pid: u64,
        source_space_hex: Option<&str>,
        source_path: &str,
        installed_at_ms: u64,
    ) -> Result<PackageUpdateOutcome, FsError> {
        let _ = self.ensure_pkg_manage(pid)?;
        let source_space = match source_space_hex.map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => Some(parse_space_id_hex(raw)?),
            None => None,
        };
        Box::pin(self.update_if_not_expanded(source_space, source_path, installed_at_ms)).await
    }

    pub async fn uninstall_package(
        &self,
        source_space: Option<SpaceId>,
        app_id: &str,
    ) -> Result<PackageUninstallOutcome, FsError> {
        let _guard = self.registry_lock.lock().await;
        let removed = uninstall_package(&self.sys, &self.local_fs, source_space, app_id).await?;
        let mut killed_pids = Vec::new();
        let mut grant_purge_err: Option<FsError> = None;
        if removed {
            let source_hex = source_space.map(|s| hex::encode(s.as_bytes()));
            purge_all_space_bindings_for_package(&self.local_fs, app_id, source_hex.as_deref())
                .await?;
            if !is_package_installed_in_any_space(
                &self.sys,
                &self.local_fs,
                source_hex.as_deref(),
                app_id,
            )
            .await?
            {
                purge_global_bindings_for_package(&self.local_fs, app_id, source_hex.as_deref())
                    .await?;
                match self.fabric.local_user().await {
                    Ok(actor) => {
                        let pkg_ref = match source_space {
                            Some(sp) => PackageRef::domain(sp.default_domain(), app_id),
                            None => PackageRef::bundled(app_id),
                        };
                        if let Err(err) = self.grants.purge_for_package(actor, &pkg_ref).await {
                            grant_purge_err = Some(err);
                        }
                    }
                    Err(err) => {
                        grant_purge_err = Some(FsError::Backend(format!(
                            "resolve local actor to purge package grants: {err}"
                        )));
                    }
                }
            }
            killed_pids = self.kill_processes_for_package(source_space, app_id)?;
            self.notify_sys_topic(SysWatchTopic::Packages);
            if let Some(err) = grant_purge_err {
                return Err(err);
            }
        }
        Ok(PackageUninstallOutcome {
            removed,
            killed_pids,
        })
    }

    pub async fn uninstall_package_for_pid(
        &self,
        pid: u64,
        source_space_hex: Option<&str>,
        app_id: &str,
    ) -> Result<PackageUninstallOutcome, FsError> {
        let _ = self.ensure_pkg_manage(pid)?;
        let source_space = {
            let _guard = self.registry_lock.lock().await;
            resolve_uninstall_source(&self.sys, &self.local_fs, source_space_hex, app_id).await?
        };
        self.uninstall_package(source_space, app_id).await
    }

    fn kill_processes_for_package(
        &self,
        source_space: Option<SpaceId>,
        app_id: &str,
    ) -> Result<Vec<u64>, FsError> {
        let matching: Vec<u64> = {
            let map = self
                .processes
                .read()
                .map_err(|_| FsError::Backend("process table lock poisoned".into()))?;
            map.values()
                .filter(|p| p.app_id == app_id && p.source_space == source_space)
                .map(|p| p.pid)
                .collect()
        };
        let mut killed = Vec::new();
        for pid in matching {
            killed.extend(self.kill_process(pid)?);
        }
        Ok(killed)
    }

    pub async fn list_bindings(&self, space: SpaceId) -> Result<Vec<BindingEntry>, FsError> {
        let _guard = self.registry_lock.lock().await;
        list_bindings(&self.local_fs, space).await
    }

    pub async fn list_bindings_for_pid(&self, pid: u64) -> Result<Vec<BindingEntry>, FsError> {
        let proc_ref = self.process(pid)?;
        if !(proc_ref.has_pkg_read() || proc_ref.has_kernel_contract(KernelContract::Wm)) {
            return Err(FsError::PermissionDenied);
        }
        self.list_bindings(proc_ref.personal_space).await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit API/protocol parameters match bridge or workflow call contract"
    )]
    async fn validate_and_set_binding(
        &self,
        proc_space: SpaceId,
        scope: BindingScope,
        match_kind: BindingMatchKind,
        key: &str,
        target_package_id: &str,
        target_source_space_hex: Option<String>,
        target_unit_id: Option<String>,
    ) -> Result<(), FsError> {
        validate_package_id(target_package_id)?;
        let _guard = self.registry_lock.lock().await;
        let installed = self.list_installed_unlocked().await?;
        let req_src = target_source_space_hex
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let matches: Vec<&PackageSummary> = installed
            .iter()
            .filter(|p| {
                p.app_id == target_package_id
                    && req_src.is_none_or(|s| p.source_space_hex.as_deref() == Some(s))
            })
            .collect();
        let pkg = if matches.is_empty() {
            return Err(FsError::NotFound);
        } else if req_src.is_some() || matches.len() == 1 {
            matches[0]
        } else {
            let cur_hex = hex::encode(proc_space.as_bytes());
            if let Some(pref) = matches
                .iter()
                .find(|p| p.source_space_hex.as_deref() == Some(cur_hex.as_str()))
            {
                *pref
            } else {
                return Err(FsError::InvalidInput(format!(
                    "ambiguous package id '{target_package_id}' across multiple source spaces; specify target_source_space_hex"
                )));
            }
        };
        if match_kind == BindingMatchKind::Contract {
            let norm_contract = normalize_binding_key(BindingMatchKind::Contract, key)?;
            if !pkg.provides.iter().any(|p| p == &norm_contract) {
                return Err(FsError::InvalidInput(format!(
                    "package '{target_package_id}' does not provide contract '{norm_contract}'"
                )));
            }
        }
        if let Some(ref uid) = target_unit_id {
            let trimmed = uid.trim();
            if !trimmed.is_empty() && !pkg.units.iter().any(|u| u.id == trimmed) {
                return Err(FsError::InvalidInput(format!(
                    "package '{target_package_id}' has no unit '{trimmed}'"
                )));
            }
        }
        let resolved_src_hex = pkg.source_space_hex.clone();
        set_binding(
            &self.local_fs,
            proc_space,
            scope,
            match_kind,
            key,
            target_package_id,
            resolved_src_hex,
            target_unit_id,
        )
        .await
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "explicit API/protocol parameters match bridge or workflow call contract"
    )]
    pub async fn set_binding_for_pid(
        &self,
        pid: u64,
        scope: BindingScope,
        match_kind: BindingMatchKind,
        key: &str,
        target_package_id: &str,
        target_source_space_hex: Option<String>,
        target_unit_id: Option<String>,
    ) -> Result<(), FsError> {
        let proc_ref = self.ensure_bindings_manage(pid)?;
        if is_local_only_binding(match_kind, key) {
            return Err(FsError::PermissionDenied);
        }
        self.validate_and_set_binding(
            proc_ref.personal_space,
            scope,
            match_kind,
            key,
            target_package_id,
            target_source_space_hex,
            target_unit_id,
        )
        .await
    }

    /// Trusted host-only operation for committing a user-selected contract provider binding
    /// (e.g. from the Unified Capability Grant Sheet multi-provider dropdown).
    #[allow(
        clippy::too_many_arguments,
        reason = "host contract binding commit specifies space, scope, contract, and provider unit provenance"
    )]
    pub async fn set_contract_binding_by_host(
        &self,
        space: SpaceId,
        scope: BindingScope,
        contract: &str,
        target_package_id: &str,
        target_source_space_hex: Option<String>,
        target_unit_id: Option<String>,
    ) -> Result<(), FsError> {
        self.validate_and_set_binding(
            space,
            scope,
            BindingMatchKind::Contract,
            contract,
            target_package_id,
            target_source_space_hex,
            target_unit_id,
        )
        .await
    }

    /// Trusted host-only operation for modifying device-local privileged surface contracts
    /// (`sys.surface.wm@1`, `sys.surface.files@1`) after explicit native
    /// user confirmation. Ordinary user-space `set_binding_for_pid` always denies these keys.
    #[allow(
        clippy::too_many_arguments,
        reason = "explicit API/protocol parameters match bridge or workflow call contract"
    )]
    pub async fn set_privileged_contract_binding(
        &self,
        space: SpaceId,
        scope: BindingScope,
        contract: &str,
        target_package_id: &str,
        target_source_space_hex: Option<String>,
        target_unit_id: Option<String>,
    ) -> Result<(), FsError> {
        if !is_local_only_binding(BindingMatchKind::Contract, contract) {
            return Err(FsError::InvalidInput(format!(
                "contract '{contract}' is not a privileged local-only surface contract"
            )));
        }
        self.validate_and_set_binding(
            space,
            scope,
            BindingMatchKind::Contract,
            contract,
            target_package_id,
            target_source_space_hex,
            target_unit_id,
        )
        .await
    }

    pub async fn clear_binding(
        &self,
        space: SpaceId,
        scope: BindingScope,
        match_kind: BindingMatchKind,
        key: &str,
    ) -> Result<(), FsError> {
        let _guard = self.registry_lock.lock().await;
        clear_binding(&self.local_fs, space, scope, match_kind, key).await
    }

    pub async fn clear_binding_for_pid(
        &self,
        pid: u64,
        scope: BindingScope,
        match_kind: BindingMatchKind,
        key: &str,
    ) -> Result<(), FsError> {
        let proc_ref = self.ensure_bindings_manage(pid)?;
        if is_local_only_binding(match_kind, key) {
            return Err(FsError::PermissionDenied);
        }
        self.clear_binding(proc_ref.personal_space, scope, match_kind, key)
            .await
    }

    /// Lists all installed exported provider units for `contract`, annotated with whether a
    /// local `Space > Global` contract binding currently selects them.
    pub async fn list_contract_provider_candidates(
        &self,
        space: SpaceId,
        contract: &str,
    ) -> Result<Vec<ServiceProviderCandidateInfo>, FsError> {
        let trimmed = contract.trim();
        let bindings = list_bindings(&self.local_fs, space).await?;
        let bound = resolve_contract_binding(&bindings, trimmed);
        let installed = list_installed_packages(&self.sys, &self.local_fs).await?;
        let mut out = Vec::new();
        for pkg in installed {
            let pkg_ref = match pkg.source_space_hex.as_deref() {
                Some(hex_str) => {
                    let src_sp = parse_space_id_hex(hex_str)?;
                    PackageRef::domain(src_sp.default_domain(), &pkg.app_id)
                }
                None => PackageRef::bundled(&pkg.app_id),
            };
            let is_bound = bound.is_some_and(|b| {
                b.target_package_id == pkg.app_id
                    && b.target_source_space_hex == pkg.source_space_hex
            });
            for unit in pkg.units {
                if !unit.exported || !unit.provides.iter().any(|c| c == trimmed) {
                    continue;
                }
                out.push(ServiceProviderCandidateInfo {
                    app_id: pkg.app_id.clone(),
                    source_space_hex: pkg.source_space_hex.clone(),
                    package_ref_key: pkg_ref.canonical_key(),
                    unit_id: unit.id,
                    unit_kind: match unit.kind {
                        UnitKind::Surface => UnitKindInfo::Surface,
                        UnitKind::Service => UnitKindInfo::Service,
                        UnitKind::Oneshot => UnitKindInfo::Oneshot,
                    },
                    name: pkg.name.clone(),
                    icon_data_url: pkg.icon_data_url.clone(),
                    is_bound,
                });
            }
        }
        out.sort_by(|a, b| {
            b.is_bound
                .cmp(&a.is_bound)
                .then_with(|| a.app_id.cmp(&b.app_id))
                .then_with(|| a.source_space_hex.cmp(&b.source_space_hex))
                .then_with(|| a.unit_id.cmp(&b.unit_id))
        });
        Ok(out)
    }

    /// Resolves the authoritative provider unit for a userland `contract`:
    /// 1. Honors local `Space > Global` `bindings` (never allowing an unbound new package to hijack
    ///    an existing binding).
    /// 2. Falls back ONLY when exactly 1 installed exported provider exists; refuses silently
    ///    picking when multiple unbound providers compete (`FsError::Conflict`).
    pub async fn resolve_userland_contract_provider(
        &self,
        space: SpaceId,
        contract: &str,
    ) -> Result<ResolvedUserlandProvider, FsError> {
        let trimmed = contract.trim();
        let bindings = list_bindings(&self.local_fs, space).await?;
        let bound = resolve_contract_binding(&bindings, trimmed).cloned();
        let units = list_installed_unit_sources(&self.sys, &self.local_fs).await?;
        let mut matches: Vec<ResolvedUserlandProvider> = Vec::new();
        for src in units {
            let source_space = match src.source_space_hex.as_deref() {
                Some(hex_str) => Some(parse_space_id_hex(hex_str)?),
                None => None,
            };
            let pkg_ref = match source_space {
                Some(sp) => PackageRef::domain(sp.default_domain(), &src.app_id),
                None => PackageRef::bundled(&src.app_id),
            };
            for unit in src.manifest.units {
                if !unit.exported || !unit.provides.iter().any(|c| c == trimmed) {
                    continue;
                }
                matches.push(ResolvedUserlandProvider {
                    app_id: src.app_id.clone(),
                    source_space_hex: src.source_space_hex.clone(),
                    package_ref: pkg_ref.clone(),
                    unit,
                });
            }
        }
        if let Some(b) = bound {
            return matches
                .into_iter()
                .find(|m| {
                    m.app_id == b.target_package_id
                        && m.source_space_hex == b.target_source_space_hex
                        && b.target_unit_id
                            .as_deref()
                            .is_none_or(|uid| uid == m.unit.id)
                })
                .ok_or(FsError::NotFound);
        }
        match matches.len() {
            0 => Err(FsError::NotFound),
            1 => matches.into_iter().next().ok_or(FsError::NotFound),
            _ => Err(FsError::Conflict),
        }
    }
}
