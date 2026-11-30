use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use space_vfs::{VfsError, VfsPath};

use super::{
    AppBuildSpec, AppManifest, ApprovedMount, CAP_IO_HTTP, CAP_SRV_CONNECT, CapabilityGrantSpec,
    CapabilityKind, CapabilityTier, ContractId, DEFAULT_SERVICE_IDLE_TIMEOUT_SECS, DomainKind,
    FileHandlerSpec, GrantedCapability, LaunchType, LocalizedText, MAX_ONESHOT_DURATION_SECS,
    MAX_SERVICE_IDLE_TIMEOUT_SECS, MIN_TIMER_TRIGGER_INTERVAL_SECS, RequestedMount, ServiceSpec,
    SpaceScope, SpaceTreeNodeKind, SrvGrant, SurfaceRole, UnitActivation, UnitKind, UnitSpec,
    UnitTrigger, validate_and_normalize_localized_text, validate_app_mount_point,
    validate_capability_invariants, validate_event_topic, validate_http_host_pattern,
    validate_package_id, validate_semver,
};
use crate::vfs::SchemaVersionV1;

#[derive(Deserialize)]
struct RawPackageJson {
    name: String,
    version: String,
    #[serde(rename = "spaceApp")]
    space_app: RawSpaceAppBlock,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawUnitSpec {
    id: String,
    #[serde(default)]
    kind: UnitKind,
    entry: String,
    #[serde(default)]
    ui_kit: bool,
    #[serde(default)]
    launch_type: LaunchType,
    #[serde(default)]
    role: SurfaceRole,
    #[serde(default)]
    exported: Option<bool>,
    #[serde(default)]
    activation: Option<UnitActivation>,
    #[serde(default)]
    idle_timeout_secs: Option<u64>,
    #[serde(default)]
    max_duration_secs: Option<u64>,
    #[serde(default)]
    provides: Vec<String>,
    #[serde(default)]
    capabilities: Vec<CapabilityGrantSpec>,
    #[serde(default)]
    triggers: Vec<UnitTrigger>,
    #[serde(default)]
    wants: Vec<String>,
    #[serde(default)]
    after: Vec<String>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawSpaceAppBlock {
    schema_version: SchemaVersionV1,
    display_name: LocalizedText,
    #[serde(default)]
    description: Option<LocalizedText>,
    icon: String,
    #[serde(default)]
    scope: DomainKind,
    #[serde(default)]
    entry: Option<String>,
    #[serde(default)]
    ui_kit: Option<bool>,
    #[serde(default)]
    launch_type: Option<LaunchType>,
    #[serde(default)]
    role: Option<SurfaceRole>,
    #[serde(default)]
    exported: Option<bool>,
    #[serde(default)]
    provides: Option<Vec<String>>,
    #[serde(default)]
    capabilities: Option<Vec<CapabilityGrantSpec>>,
    #[serde(default)]
    triggers: Option<Vec<UnitTrigger>>,
    #[serde(default)]
    units: Option<Vec<RawUnitSpec>>,
    #[serde(default)]
    build: Option<AppBuildSpec>,
}

fn normalize_handler_extensions(exts: Vec<String>) -> Vec<String> {
    exts.into_iter()
        .map(|ext| {
            let trimmed = ext.trim().to_ascii_lowercase();
            if trimmed.starts_with('.') {
                trimmed
            } else {
                format!(".{trimmed}")
            }
        })
        .filter(|ext| ext.len() > 1)
        .collect()
}

fn normalize_lowercase_list(items: Vec<String>) -> Vec<String> {
    items
        .into_iter()
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn detect_unit_cycles(units: &[UnitSpec]) -> Result<(), VfsError> {
    let unit_ids: BTreeSet<&str> = units.iter().map(|u| u.id.as_str()).collect();
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for u in units {
        let mut deps = Vec::new();
        for dep in u.wants.iter().chain(u.after.iter()) {
            let trimmed = dep.trim();
            if trimmed.is_empty() || !unit_ids.contains(trimmed) {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{}' references unknown dependency '{}'",
                    u.id, dep
                )));
            }
            if trimmed == u.id {
                return Err(VfsError::InvalidInput(format!(
                    "cyclic unit dependency on '{}'",
                    u.id
                )));
            }
            deps.push(trimmed);
        }
        adj.insert(u.id.as_str(), deps);
    }

    let mut state: BTreeMap<&str, u8> = BTreeMap::new();
    fn visit<'a>(
        node: &'a str,
        adj: &BTreeMap<&'a str, Vec<&'a str>>,
        state: &mut BTreeMap<&'a str, u8>,
    ) -> Result<(), VfsError> {
        match state.get(node).copied().unwrap_or(0) {
            1 => return Err(VfsError::InvalidInput("cyclic unit dependency".into())),
            2 => return Ok(()),
            _ => {}
        }
        state.insert(node, 1);
        if let Some(neighbors) = adj.get(node) {
            for &next in neighbors {
                visit(next, adj, state)?;
            }
        }
        state.insert(node, 2);
        Ok(())
    }

    for u in units {
        visit(u.id.as_str(), &adj, &mut state)?;
    }
    Ok(())
}

fn validate_unit_id(id: &str) -> Result<(), VfsError> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
    {
        return Err(VfsError::InvalidInput(format!(
            "invalid unit id '{id}' (must match [a-z0-9_-]{{1,64}})"
        )));
    }
    Ok(())
}

fn validate_and_normalize_capability(
    cap: &mut CapabilityGrantSpec,
    unit_kind: UnitKind,
    unit_id: &str,
    manifest_scope: DomainKind,
    seen_mount_subpaths: &mut BTreeMap<String, String>,
) -> Result<Vec<GrantedCapability>, VfsError> {
    let cap_id = cap.id();
    cap.reason = match cap.reason.take() {
        Some(raw) => Some(validate_and_normalize_localized_text(
            raw,
            &format!("unit '{unit_id}' capability '{cap_id}'.reason"),
        )?),
        None => None,
    };

    match &mut cap.kind {
        CapabilityKind::VfsMount(args) => {
            if args.scope == SpaceScope::All && manifest_scope != DomainKind::Home {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{unit_id}' vfs:mount(all_spaces, {}) is restricted to home-scoped packages",
                    args.node.as_str()
                )));
            }
            if args.scope == SpaceScope::Current && args.node == SpaceTreeNodeKind::Files {
                let raw_mp = args.mount_point.as_deref().unwrap_or("/space");
                let raw_sub = args.subpath.as_deref().unwrap_or("/");
                let mp = validate_app_mount_point(raw_mp)?;
                let sub = VfsPath::parse(raw_sub)?;
                args.mount_point = Some(mp.as_str().to_owned());
                args.subpath = Some(sub.as_str().to_owned());
                if let Some(prev_sub) = seen_mount_subpaths.get(mp.as_str()) {
                    if prev_sub != sub.as_str() {
                        return Err(VfsError::InvalidInput(format!(
                            "conflicting mountPoint '{}' maps to both '{}' and '{}'",
                            mp.as_str(),
                            prev_sub,
                            sub.as_str()
                        )));
                    }
                } else {
                    seen_mount_subpaths.insert(mp.as_str().to_owned(), sub.as_str().to_owned());
                }
            } else if args.subpath.is_some() || args.mount_point.is_some() {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{unit_id}' vfs:mount({}, {}) does not accept custom subpath or mountPoint",
                    args.scope.as_str(),
                    args.node.as_str()
                )));
            }
        }
        CapabilityKind::VfsLocal => {
            if manifest_scope != DomainKind::Home {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{unit_id}' vfs:local is restricted to home-scoped packages"
                )));
            }
        }
        CapabilityKind::SrvConnect(args) => {
            if args.contracts.is_empty() {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{unit_id}' capability '{CAP_SRV_CONNECT}' requires a non-empty contracts array"
                )));
            }
            let mut normalized = BTreeSet::new();
            for raw in &args.contracts {
                let parsed = SrvGrant::parse_contract(raw)?;
                normalized.insert(parsed.contract_str().to_owned());
            }
            args.contracts = normalized.into_iter().collect();
        }
        CapabilityKind::IoHttp(args) => {
            if args.hosts.is_empty() {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{unit_id}' capability '{CAP_IO_HTTP}' requires a non-empty hosts allowlist"
                )));
            }
            let mut normalized_hosts = BTreeSet::new();
            for raw_host in &args.hosts {
                normalized_hosts.insert(validate_http_host_pattern(raw_host)?);
            }
            args.hosts = normalized_hosts.into_iter().collect();
        }
        CapabilityKind::IoMedia(_) | CapabilityKind::IoShell => {}
    }

    let grants = cap.expanded_grants()?;
    for grant in &grants {
        if unit_kind != UnitKind::Surface && grant.is_ui_or_control_plane() {
            return Err(VfsError::InvalidInput(format!(
                "headless unit '{unit_id}' cannot request UI/control-plane capability '{grant}'"
            )));
        }
        if grant.tier() == CapabilityTier::Tier2 && cap.reason.is_none() {
            return Err(VfsError::InvalidInput(format!(
                "unit '{unit_id}' tier-2 capability '{grant}' requires a non-empty localized reason"
            )));
        }
    }
    Ok(grants)
}

impl AppManifest {
    /// Strictly parses and validates a package's single-source-of-truth `package.json`.
    pub fn parse_validated(bytes: &[u8], expected_id: &str) -> Result<Self, VfsError> {
        let raw: RawPackageJson = serde_json::from_slice(bytes)
            .map_err(|e| VfsError::InvalidInput(format!("invalid package.json: {e}")))?;

        let block = raw.space_app;
        let has_single_unit_fields = block.entry.is_some()
            || block.ui_kit.is_some()
            || block.launch_type.is_some()
            || block.role.is_some()
            || block.exported.is_some()
            || block.provides.is_some()
            || block.capabilities.is_some()
            || block.triggers.is_some();

        let units: Vec<UnitSpec> = match block.units {
            Some(raw_units) => {
                if has_single_unit_fields {
                    return Err(VfsError::InvalidInput(
                        "package.json spaceApp block cannot combine top-level single-unit fields with 'units'"
                            .into(),
                    ));
                }
                if raw_units.is_empty() {
                    return Err(VfsError::InvalidInput(
                        "package.json spaceApp.units must not be empty".into(),
                    ));
                }
                let mut primary_surface_seen = false;
                raw_units
                    .into_iter()
                    .map(|u| {
                        let default_exported =
                            if u.kind == UnitKind::Surface && !primary_surface_seen {
                                primary_surface_seen = true;
                                true
                            } else {
                                false
                            };
                        let default_activation = match u.kind {
                            UnitKind::Surface => UnitActivation::Manual,
                            UnitKind::Service | UnitKind::Oneshot => UnitActivation::OnDemand,
                        };
                        UnitSpec {
                            id: u.id,
                            kind: u.kind,
                            entry: u.entry,
                            ui_kit: u.ui_kit,
                            launch_type: u.launch_type,
                            role: u.role,
                            exported: u.exported.unwrap_or(default_exported),
                            activation: u.activation.unwrap_or(default_activation),
                            idle_timeout_secs: u.idle_timeout_secs,
                            max_duration_secs: u.max_duration_secs,
                            provides: u.provides,
                            capabilities: u.capabilities,
                            triggers: u.triggers,
                            wants: u.wants,
                            after: u.after,
                        }
                    })
                    .collect()
            }
            None => {
                let entry = block.entry.ok_or_else(|| {
                    VfsError::InvalidInput(
                        "package.json spaceApp block must declare either 'units' or top-level 'entry'"
                            .into(),
                    )
                })?;
                vec![UnitSpec {
                    id: "main".to_owned(),
                    kind: UnitKind::Surface,
                    entry,
                    ui_kit: block.ui_kit.unwrap_or(false),
                    launch_type: block.launch_type.unwrap_or(LaunchType::Singleton),
                    role: block.role.unwrap_or(SurfaceRole::Toplevel),
                    exported: block.exported.unwrap_or(true),
                    activation: UnitActivation::Manual,
                    idle_timeout_secs: None,
                    max_duration_secs: None,
                    provides: block.provides.unwrap_or_default(),
                    capabilities: block.capabilities.unwrap_or_default(),
                    triggers: block.triggers.unwrap_or_default(),
                    wants: Vec::new(),
                    after: Vec::new(),
                }]
            }
        };

        let manifest = Self {
            schema_version: block.schema_version,
            id: raw.name,
            name: block.display_name,
            version: raw.version,
            icon: block.icon,
            scope: block.scope,
            description: block.description,
            entry: String::new(),
            ui_kit: false,
            launch_type: LaunchType::Singleton,
            units,
            build: block.build,
            capabilities: Vec::new(),
            requested_mounts: Vec::new(),
            file_handlers: Vec::new(),
            services: Vec::new(),
        };
        manifest.validate_for_package(expected_id)
    }

    pub fn validate_for_package(mut self, expected_id: &str) -> Result<Self, VfsError> {
        validate_package_id(expected_id)?;

        let trimmed_id = self.id.trim();
        if trimmed_id != expected_id {
            return Err(VfsError::InvalidInput(format!(
                "package.json name '{trimmed_id}' must match directory name '{expected_id}'"
            )));
        }
        self.id = expected_id.to_owned();

        validate_semver(&self.version)?;

        self.name = validate_and_normalize_localized_text(
            std::mem::take(&mut self.name),
            "package.json spaceApp.displayName",
        )?;
        self.description = match self.description.take() {
            Some(desc) => Some(validate_and_normalize_localized_text(
                desc,
                "package.json spaceApp.description",
            )?),
            None => None,
        };

        self.icon = self.icon.trim().to_owned();
        if self.icon.is_empty() {
            return Err(VfsError::InvalidInput(
                "package.json spaceApp.icon is required and must not be empty".into(),
            ));
        }
        let icon_path = VfsPath::parse("/app")?.join(&self.icon)?;
        let ext = crate::runtime_services::content_type::normalize_extension(
            icon_path.file_name().unwrap_or_default(),
        );
        if !matches!(
            ext.as_str(),
            ".svg" | ".png" | ".webp" | ".jpg" | ".jpeg" | ".gif"
        ) {
            return Err(VfsError::InvalidInput(format!(
                "unsupported package icon extension '{}' (expected .svg, .png, .webp, .jpg, or .gif)",
                self.icon
            )));
        }

        if let Some(ref build) = self.build {
            if build.builder.trim().is_empty() {
                return Err(VfsError::InvalidInput(
                    "package.json spaceApp.build.builder must not be empty".into(),
                ));
            }
            for entry in &build.entries {
                let _ = VfsPath::parse("/app")?.join(entry)?;
            }
        }

        if self.units.is_empty() {
            return Err(VfsError::InvalidInput(
                "package must define at least one unit".into(),
            ));
        }

        let mut seen_units = BTreeSet::new();
        let mut seen_mount_subpaths: BTreeMap<String, String> = BTreeMap::new();
        let mut pkg_grants = BTreeSet::new();
        let manifest_scope = self.scope;

        for unit in &mut self.units {
            unit.id = unit.id.trim().to_owned();
            validate_unit_id(&unit.id)?;
            if !seen_units.insert(unit.id.clone()) {
                return Err(VfsError::InvalidInput(format!(
                    "duplicate unit id '{}'",
                    unit.id
                )));
            }
            if unit.entry.trim().is_empty() {
                return Err(VfsError::InvalidInput(format!(
                    "unit '{}' entry must not be empty",
                    unit.id
                )));
            }
            let _ = VfsPath::parse("/app")?.join(&unit.entry)?;

            match unit.kind {
                UnitKind::Surface => {}
                UnitKind::Service => {
                    if unit.activation != UnitActivation::OnDemand {
                        return Err(VfsError::InvalidInput(format!(
                            "service unit '{}' must use on_demand activation",
                            unit.id
                        )));
                    }
                    let timeout = unit
                        .idle_timeout_secs
                        .unwrap_or(DEFAULT_SERVICE_IDLE_TIMEOUT_SECS);
                    if timeout == 0 || timeout > MAX_SERVICE_IDLE_TIMEOUT_SECS {
                        return Err(VfsError::InvalidInput(format!(
                            "service unit '{}' idleTimeoutSecs must be within 1..={MAX_SERVICE_IDLE_TIMEOUT_SECS}",
                            unit.id
                        )));
                    }
                    unit.idle_timeout_secs = Some(timeout);
                }
                UnitKind::Oneshot => {
                    let max_dur = unit.max_duration_secs.unwrap_or(MAX_ONESHOT_DURATION_SECS);
                    if max_dur == 0 || max_dur > MAX_ONESHOT_DURATION_SECS {
                        return Err(VfsError::InvalidInput(format!(
                            "oneshot unit '{}' maxDurationSecs must be within 1..={MAX_ONESHOT_DURATION_SECS}",
                            unit.id
                        )));
                    }
                    unit.max_duration_secs = Some(max_dur);
                }
            }

            let mut unit_grants = BTreeSet::new();
            let mut unit_mount_points = BTreeSet::new();
            for cap in &mut unit.capabilities {
                let grants = validate_and_normalize_capability(
                    cap,
                    unit.kind,
                    &unit.id,
                    manifest_scope,
                    &mut seen_mount_subpaths,
                )?;
                let is_custom_files_mount = cap.current_space_files_mount().is_some();
                if let Some(rm) = cap.current_space_files_mount()
                    && !unit_mount_points.insert(rm.mount_point.clone())
                {
                    return Err(VfsError::InvalidInput(format!(
                        "unit '{}' declares duplicate mountPoint '{}'",
                        unit.id, rm.mount_point
                    )));
                }
                for g in grants {
                    if !is_custom_files_mount && !unit_grants.insert(g.clone()) {
                        return Err(VfsError::InvalidInput(format!(
                            "unit '{}' declares duplicate capability '{g}'",
                            unit.id
                        )));
                    }
                    unit_grants.insert(g.clone());
                    pkg_grants.insert(g);
                }
            }
            validate_capability_invariants(&unit_grants, manifest_scope)?;

            // Strictly validate userland `provides`: reserved `kernel.*` contracts are forbidden.
            let mut normalized_provides = BTreeSet::new();
            for raw_contract in &unit.provides {
                let parsed = ContractId::parse_userland(raw_contract)?;
                normalized_provides.insert(parsed.as_str().to_owned());
            }
            unit.provides = normalized_provides.into_iter().collect();

            for trigger in &mut unit.triggers {
                match trigger {
                    UnitTrigger::Intent {
                        id,
                        actions,
                        mime_types,
                        extensions,
                        max_files,
                        ..
                    } => {
                        if id.trim().is_empty() {
                            return Err(VfsError::InvalidInput(
                                "intent trigger id must not be empty".into(),
                            ));
                        }
                        if *max_files == 0 {
                            return Err(VfsError::InvalidInput(
                                "intent trigger maxFiles must be >= 1".into(),
                            ));
                        }
                        *actions = normalize_lowercase_list(std::mem::take(actions));
                        *mime_types = normalize_lowercase_list(std::mem::take(mime_types));
                        *extensions = normalize_handler_extensions(std::mem::take(extensions));
                    }
                    UnitTrigger::ServiceConnect { contract } => {
                        let parsed = ContractId::parse_userland(contract)?;
                        *contract = parsed.as_str().to_owned();
                    }
                    UnitTrigger::VfsChange { mount } => {
                        if mount.trim().is_empty() {
                            return Err(VfsError::InvalidInput(
                                "vfs_change trigger requires mount".into(),
                            ));
                        }
                    }
                    UnitTrigger::Timer { interval_secs } => {
                        if interval_secs.get() < MIN_TIMER_TRIGGER_INTERVAL_SECS {
                            return Err(VfsError::InvalidInput(format!(
                                "unit '{}' timer intervalSecs must be >= {MIN_TIMER_TRIGGER_INTERVAL_SECS}",
                                unit.id
                            )));
                        }
                    }
                    UnitTrigger::Topic { topic } => {
                        let normalized = topic.trim().to_owned();
                        validate_event_topic(&normalized, true)?;
                        *topic = normalized;
                    }
                }
            }
        }

        detect_unit_cycles(&self.units)?;
        validate_capability_invariants(&pkg_grants, manifest_scope)?;

        if let Some(primary) = self.primary_surface_unit().cloned() {
            self.entry = primary.entry;
            self.ui_kit = primary.ui_kit;
            self.launch_type = primary.launch_type;
        } else {
            self.entry = self.units[0].entry.clone();
            self.ui_kit = false;
            self.launch_type = self.units[0].launch_type;
        }
        self.capabilities = pkg_grants.into_iter().map(|g| g.to_key()).collect();
        self.requested_mounts = self.all_requested_mounts();
        self.file_handlers = self.derived_file_handlers();
        self.services = self.derived_services();

        Ok(self)
    }

    pub fn primary_surface_unit(&self) -> Option<&UnitSpec> {
        self.units
            .iter()
            .find(|u| u.kind == UnitKind::Surface)
            .or_else(|| self.units.first())
    }

    pub fn unit(&self, unit_id: &str) -> Option<&UnitSpec> {
        self.units.iter().find(|u| u.id == unit_id)
    }

    pub fn provides_contract(&self, contract: &str) -> bool {
        self.units
            .iter()
            .any(|u| u.provides.iter().any(|p| p == contract))
    }

    pub fn all_provides(&self) -> Vec<String> {
        self.units
            .iter()
            .flat_map(|u| u.provides.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn all_capabilities(&self) -> Vec<String> {
        let mut keys = BTreeSet::new();
        for unit in &self.units {
            for k in unit.capability_keys() {
                keys.insert(k);
            }
        }
        keys.into_iter().collect()
    }

    pub fn capability_reasons(&self) -> BTreeMap<String, LocalizedText> {
        let mut out = BTreeMap::new();
        for cap in self.units.iter().flat_map(|u| u.capabilities.iter()) {
            let Some(ref reason) = cap.reason else {
                continue;
            };
            if let Ok(grants) = cap.expanded_grants() {
                for g in grants {
                    out.entry(g.to_key()).or_insert_with(|| reason.clone());
                }
            }
        }
        out
    }

    pub fn all_requested_mounts(&self) -> Vec<RequestedMount> {
        let mut by_mp: BTreeMap<String, RequestedMount> = BTreeMap::new();
        for m in self.units.iter().flat_map(UnitSpec::requested_mounts) {
            by_mp
                .entry(m.mount_point.clone())
                .and_modify(|prev| {
                    prev.writable |= m.writable;
                })
                .or_insert(m);
        }
        by_mp.into_values().collect()
    }

    pub fn derived_file_handlers(&self) -> Vec<FileHandlerSpec> {
        let mut out = Vec::new();
        for unit in &self.units {
            if unit.kind != UnitKind::Surface {
                continue;
            }
            for trig in &unit.triggers {
                if let UnitTrigger::Intent {
                    id,
                    target_kind,
                    actions,
                    mime_types,
                    extensions,
                    max_files,
                } = trig
                {
                    out.push(FileHandlerSpec {
                        id: id.clone(),
                        target_kind: *target_kind,
                        actions: actions.clone(),
                        mime_types: mime_types.clone(),
                        extensions: extensions.clone(),
                        max_files: *max_files,
                    });
                }
            }
        }
        out
    }

    pub fn service_units(&self) -> Vec<&UnitSpec> {
        self.units
            .iter()
            .filter(|u| u.kind == UnitKind::Service)
            .collect()
    }

    pub fn derived_services(&self) -> Vec<ServiceSpec> {
        self.service_units()
            .into_iter()
            .map(|unit| {
                let triggers: Vec<String> = unit
                    .triggers
                    .iter()
                    .map(|t| match t {
                        UnitTrigger::Intent { id, .. } => format!("intent:{id}"),
                        UnitTrigger::ServiceConnect { contract } => {
                            format!("service_connect:{contract}")
                        }
                        UnitTrigger::VfsChange { mount } => format!("vfs_change:{mount}"),
                        UnitTrigger::Timer { interval_secs } => format!("timer:{interval_secs}s"),
                        UnitTrigger::Topic { topic } => format!("topic:{topic}"),
                    })
                    .collect();
                ServiceSpec {
                    id: unit.id.clone(),
                    entry: unit.entry.clone(),
                    triggers,
                }
            })
            .collect()
    }

    /// Computes a deterministic BLAKE3 digest binding a `PackageRevision` (`tree_hash_hex`)
    /// together with the complete structured permission surface (every unit's approved atomic
    /// grants and approved `current_space/files` mounts).
    pub fn compute_permission_set_hash(
        &self,
        package_revision_hex: &str,
        approved_capabilities: &[String],
        approved_mounts: &[ApprovedMount],
    ) -> String {
        let approved_cap_set: BTreeSet<&str> =
            approved_capabilities.iter().map(String::as_str).collect();
        let mut hasher = blake3::Hasher::new();
        hasher.update(b"spacekernel/permission-set/v1\0");
        hasher.update(package_revision_hex.as_bytes());
        hasher.update(b"\0");
        hasher.update(match self.scope {
            DomainKind::Space => b"space\0",
            DomainKind::Home => b"home\0",
        });

        let mut sorted_units: Vec<&UnitSpec> = self.units.iter().collect();
        sorted_units.sort_by(|a, b| a.id.cmp(&b.id));
        for unit in sorted_units {
            hasher.update(b"U\0");
            hasher.update(unit.id.as_bytes());
            hasher.update(if unit.exported { b":exp\0" } else { b":int\0" });

            let mut unit_grant_keys: BTreeSet<String> = BTreeSet::new();
            if let Ok(grants) = unit.granted_capabilities() {
                for g in grants {
                    let key = g.to_key();
                    if approved_cap_set.contains(key.as_str()) {
                        unit_grant_keys.insert(key);
                    }
                }
            }
            for key in &unit_grant_keys {
                hasher.update(b"G:");
                hasher.update(key.as_bytes());
                hasher.update(b"\0");
            }
        }

        let mut sorted_mounts: Vec<(&str, &str, bool)> = approved_mounts
            .iter()
            .map(|m| (m.mount_point.as_str(), m.space_subpath.as_str(), m.writable))
            .collect();
        sorted_mounts.sort();
        for (mp, sub, w) in sorted_mounts {
            hasher.update(b"M:");
            hasher.update(mp.as_bytes());
            hasher.update(b"=");
            hasher.update(sub.as_bytes());
            hasher.update(if w { b":rw\0" } else { b":ro\0" });
        }

        hex::encode(hasher.finalize().as_bytes())
    }

    /// Returns `true` when `incoming` widens any unit's structured three-plane capabilities
    /// (checked by pure product-lattice [`GrantedCapability::is_covered_by`]), `exported`
    /// exposure, `provides` contracts, non-intent triggers, or `current_space/files` mount points.
    pub fn has_expanded_permissions(&self, incoming: &Self) -> bool {
        if self.scope != incoming.scope {
            return true;
        }
        let prev_units: BTreeMap<&str, &UnitSpec> =
            self.units.iter().map(|u| (u.id.as_str(), u)).collect();
        for inc_unit in &incoming.units {
            let Ok(inc_grants) = inc_unit.granted_capabilities() else {
                return true;
            };
            let inc_mounts = inc_unit.requested_mounts();
            let inc_has_any_grant = !inc_grants.is_empty() || !inc_mounts.is_empty();
            let Some(old_unit) = prev_units.get(inc_unit.id.as_str()) else {
                let inc_has_non_intent_trigger = inc_unit
                    .triggers
                    .iter()
                    .any(|t| !matches!(t, UnitTrigger::Intent { .. }));
                if inc_has_any_grant
                    || inc_unit.kind != UnitKind::Surface
                    || inc_unit.exported
                    || !inc_unit.provides.is_empty()
                    || inc_has_non_intent_trigger
                {
                    return true;
                }
                continue;
            };
            if old_unit.kind != inc_unit.kind {
                return true;
            }
            if !old_unit.exported
                && inc_unit.exported
                && (inc_has_any_grant || !inc_unit.provides.is_empty())
            {
                return true;
            }
            if inc_unit.exported
                && inc_unit
                    .provides
                    .iter()
                    .any(|p| !old_unit.provides.contains(p))
            {
                return true;
            }
            for inc_trig in &inc_unit.triggers {
                if !matches!(inc_trig, UnitTrigger::Intent { .. })
                    && !old_unit.triggers.contains(inc_trig)
                {
                    return true;
                }
            }
            let Ok(old_grants) = old_unit.granted_capabilities() else {
                return true;
            };
            for inc_g in &inc_grants {
                let covered = old_grants.iter().any(|old_g| inc_g.is_covered_by(old_g));
                if !covered {
                    return true;
                }
            }
            let old_mounts: BTreeMap<String, (String, bool)> = old_unit
                .requested_mounts()
                .into_iter()
                .map(|m| (m.mount_point, (m.space_subpath, m.writable)))
                .collect();
            for inc_m in inc_mounts {
                let Some((old_sub, old_w)) = old_mounts.get(&inc_m.mount_point) else {
                    return true;
                };
                if inc_m.writable && !*old_w {
                    return true;
                }
                let Ok(old_p) = VfsPath::parse(old_sub) else {
                    return true;
                };
                let Ok(inc_p) = VfsPath::parse(&inc_m.space_subpath) else {
                    return true;
                };
                if inc_p.strip_prefix(&old_p).is_none() {
                    return true;
                }
            }
        }
        false
    }
}
