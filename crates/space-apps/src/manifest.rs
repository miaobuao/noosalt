use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use space_vfs::{
    MemoryBackend, Namespace, SubtreeBackend, VfsBackend, VfsError, VfsNodeKind, VfsPath,
};

pub const PKG_DESKTOP: &str = "com.noosalt.desktop";
pub const PKG_FILES: &str = "com.noosalt.files";
pub const PKG_MARKDOWN: &str = "com.noosalt.markdown";
pub const PKG_TEXT_EDITOR: &str = "com.noosalt.text-editor";
pub const PKG_MEMBERS: &str = "com.noosalt.members";
pub const PKG_APP_STORE: &str = "com.noosalt.app-store";
pub const PKG_TERMINAL: &str = "com.noosalt.terminal";
pub const PKG_AGENT: &str = "com.noosalt.agent";
pub const PKG_CHAT: &str = "com.noosalt.chat";

pub const CONTRACT_SURFACE_DESKTOP: &str = "com.noosalt.surface.desktop@1";
pub const CONTRACT_BUILDER_STATIC: &str = "com.noosalt.builder.static@1";
pub const CONTRACT_BUILDER_TSX: &str = "com.noosalt.builder.tsx@1";

pub const CAP_WM: &str = "com.noosalt.wm@1";
pub const CAP_PKG_READ: &str = "com.noosalt.pkg@1:read";
pub const CAP_PKG_MANAGE: &str = "com.noosalt.pkg@1:manage";
pub const CAP_BINDINGS_MANAGE: &str = "com.noosalt.bindings@1";
pub const CAP_INTENT_OPEN: &str = "com.noosalt.intent@1:open";
pub const CAP_INTENT_SAVE_AS: &str = "com.noosalt.intent@1:save_as";
pub const CAP_INTENT_PICK_FILES: &str = "com.noosalt.intent@1:pick_files";
pub const CAP_SHELL_EXEC: &str = "com.noosalt.shell@1";
pub const CAP_SERVICE_BACKGROUND: &str = "com.noosalt.service@1:background";
pub const CAP_MEMBERS_READ: &str = "com.noosalt.members@1:read";
pub const CAP_MEMBERS_MANAGE: &str = "com.noosalt.members@1:manage";
pub const CAP_REALTIME: &str = "com.noosalt.realtime@1";
pub const CAP_NET_HTTP: &str = "com.noosalt.net@1:http";
pub const CAP_HOME_AGENT: &str = "com.noosalt.home@1:agent";
pub const CAP_CONVERSATIONS: &str = "com.noosalt.conversations@1";
pub const CAP_MEMBER_CHANNEL: &str = "com.noosalt.member-channel@1";
pub const CAP_EVENT_BUS: &str = "com.noosalt.event-bus@1";

const MAX_EVENT_TOPIC_LEN: usize = 128;

pub fn validate_event_topic(topic: &str, allow_wildcard: bool) -> Result<(), VfsError> {
    let trimmed = topic.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_EVENT_TOPIC_LEN || trimmed != topic {
        return Err(VfsError::InvalidInput(format!(
            "invalid event topic '{topic}'"
        )));
    }
    if trimmed == "*" {
        if allow_wildcard {
            return Ok(());
        }
        return Err(VfsError::InvalidInput(
            "wildcard '*' is only allowed when subscribing to topics".into(),
        ));
    }
    if trimmed.starts_with('.') || trimmed.ends_with('.') || trimmed.contains("..") {
        return Err(VfsError::InvalidInput(format!(
            "invalid event topic '{topic}'"
        )));
    }
    let body = match trimmed.strip_suffix(".*") {
        Some(prefix) => {
            if !allow_wildcard || prefix.is_empty() {
                return Err(VfsError::InvalidInput(format!(
                    "wildcard topic suffix '.*' not allowed here: '{topic}'"
                )));
            }
            prefix
        }
        None => trimmed,
    };
    if !body
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'/'))
    {
        return Err(VfsError::InvalidInput(format!(
            "invalid characters in event topic '{topic}'"
        )));
    }
    Ok(())
}

pub fn topic_pattern_matches(pattern: &str, topic: &str) -> bool {
    if pattern == "*" || pattern == topic {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix(".*") {
        return topic == prefix || topic.starts_with(&format!("{prefix}."));
    }
    false
}

const MAX_PACKAGE_ID_LEN: usize = 128;
const RESERVED_APP_PREFIXES: &[&str] = &[
    "/sys", "/local", "/home", "/open", "/app", "/var", "/dev", "/spaces",
];

fn default_schema_version() -> u64 {
    1
}

fn default_builder_contract() -> String {
    CONTRACT_BUILDER_STATIC.to_owned()
}

pub fn validate_package_id(id: &str) -> Result<(), VfsError> {
    if id.is_empty() || id.len() > MAX_PACKAGE_ID_LEN {
        return Err(VfsError::InvalidInput(format!(
            "invalid reverse-DNS package id '{id}'"
        )));
    }
    let segments: Vec<&str> = id.split('.').collect();
    if segments.len() < 3 {
        return Err(VfsError::InvalidInput(format!(
            "package id '{id}' must contain at least 3 dot-separated segments"
        )));
    }
    for (idx, seg) in segments.iter().enumerate() {
        if seg.is_empty() || seg.starts_with('-') || seg.ends_with('-') {
            return Err(VfsError::InvalidInput(format!(
                "invalid package id segment '{seg}' in '{id}'"
            )));
        }
        let mut bytes = seg.bytes();
        let Some(first) = bytes.next() else {
            return Err(VfsError::InvalidInput(format!(
                "empty package id segment in '{id}'"
            )));
        };
        let valid_first = if idx == 0 {
            first.is_ascii_lowercase()
        } else {
            first.is_ascii_lowercase() || first.is_ascii_digit()
        };
        if !valid_first || !bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(VfsError::InvalidInput(format!(
                "invalid characters in package id '{id}'"
            )));
        }
    }
    Ok(())
}

pub fn is_reserved_system_package(id: &str) -> bool {
    id == "com.noosalt" || id.starts_with("com.noosalt.")
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchMode {
    #[default]
    SingleInstance,
    MultiInstance,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitKind {
    #[default]
    Surface,
    Service,
    Oneshot,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnitActivation {
    #[default]
    Manual,
    OnDemand,
    Eager,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UnitTrigger {
    Intent {
        id: String,
        #[serde(default)]
        actions: Vec<String>,
        #[serde(default)]
        mime_types: Vec<String>,
        #[serde(default)]
        extensions: Vec<String>,
    },
    ServiceConnect {
        contract: String,
    },
    VfsChange {
        mount: String,
    },
    Timer {
        interval_secs: u64,
    },
    Topic {
        topic: String,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RequestedMount {
    pub mount_point: String,
    pub space_subpath: String,
    pub writable: bool,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApprovedMount {
    pub mount_point: String,
    pub space_subpath: String,
    pub writable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FileHandlerSpec {
    pub id: String,
    #[serde(default)]
    pub actions: Vec<String>,
    #[serde(default)]
    pub mime_types: Vec<String>,
    #[serde(default)]
    pub extensions: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ServiceSpec {
    pub id: String,
    pub entry: String,
    #[serde(default)]
    pub triggers: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UnitSpec {
    pub id: String,
    #[serde(default)]
    pub kind: UnitKind,
    pub entry: String,
    #[serde(default)]
    pub ui_kit: bool,
    #[serde(default)]
    pub launch_mode: LaunchMode,
    #[serde(default)]
    pub activation: UnitActivation,
    #[serde(default)]
    pub provides: Vec<String>,
    #[serde(default)]
    pub triggers: Vec<UnitTrigger>,
    #[serde(default)]
    pub wants: Vec<String>,
    #[serde(default)]
    pub after: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub requested_mounts: Vec<RequestedMount>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AppBuildSpec {
    #[serde(default = "default_builder_contract")]
    pub builder: String,
    #[serde(default)]
    pub entries: Vec<String>,
    #[serde(default)]
    pub config: serde_json::Value,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AppManifest {
    #[serde(default = "default_schema_version")]
    pub schema_version: u64,
    pub id: String,
    pub name: String,
    pub version: String,
    #[serde(default)]
    pub entry: String,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub accent: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub ui_kit: bool,
    #[serde(default)]
    pub launch_mode: LaunchMode,
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub requested_mounts: Vec<RequestedMount>,
    #[serde(default)]
    pub file_handlers: Vec<FileHandlerSpec>,
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
    #[serde(default)]
    pub units: Vec<UnitSpec>,
    #[serde(default)]
    pub build: Option<AppBuildSpec>,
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

    // 0 = unvisited, 1 = visiting, 2 = visited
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

impl AppManifest {
    pub fn parse_validated(
        bytes: &[u8],
        expected_id: &str,
        allow_reserved_system: bool,
    ) -> Result<Self, VfsError> {
        let manifest: Self = serde_json::from_slice(bytes)
            .map_err(|e| VfsError::InvalidInput(format!("invalid manifest.json: {e}")))?;
        manifest.validate_for_package(expected_id, allow_reserved_system)
    }

    pub fn validate_for_package(
        mut self,
        expected_id: &str,
        allow_reserved_system: bool,
    ) -> Result<Self, VfsError> {
        validate_package_id(expected_id)?;
        if !allow_reserved_system && is_reserved_system_package(expected_id) {
            return Err(VfsError::PermissionDenied);
        }

        if self.schema_version != 1 {
            return Err(VfsError::InvalidInput(format!(
                "unsupported manifest schema_version {}",
                self.schema_version
            )));
        }
        let trimmed_id = self.id.trim();
        if !trimmed_id.is_empty() && trimmed_id != expected_id {
            return Err(VfsError::InvalidInput(format!(
                "manifest id '{trimmed_id}' must match directory name '{expected_id}'"
            )));
        }
        self.id = expected_id.to_owned();

        if self.name.trim().is_empty() {
            return Err(VfsError::InvalidInput(
                "manifest name must not be empty".into(),
            ));
        }

        self.icon = self
            .icon
            .take()
            .map(|raw| raw.trim().to_owned())
            .filter(|s| !s.is_empty());
        if let Some(ref icon) = self.icon {
            let icon_path = VfsPath::parse("/app")?.join(icon)?;
            let ext =
                crate::content_type::normalize_extension(icon_path.file_name().unwrap_or_default());
            if !matches!(ext.as_str(), ".svg" | ".png" | ".webp") {
                return Err(VfsError::InvalidInput(format!(
                    "unsupported manifest icon extension '{icon}' (expected .svg, .png, or .webp)"
                )));
            }
        }

        self.accent = self
            .accent
            .take()
            .map(|raw| raw.trim().to_owned())
            .filter(|s| !s.is_empty());
        if let Some(ref accent) = self.accent {
            let valid = accent.len() == 7
                && accent.starts_with('#')
                && accent[1..].bytes().all(|b| b.is_ascii_hexdigit());
            if !valid {
                return Err(VfsError::InvalidInput(format!(
                    "invalid manifest accent color '{accent}' (expected #RRGGBB)"
                )));
            }
        }

        for handler in &mut self.file_handlers {
            handler.actions = normalize_lowercase_list(std::mem::take(&mut handler.actions));
            handler.mime_types = normalize_lowercase_list(std::mem::take(&mut handler.mime_types));
            handler.extensions =
                normalize_handler_extensions(std::mem::take(&mut handler.extensions));
        }

        // Normalize single-unit shorthand into canonical `units` IR when omitted.
        if self.units.is_empty() {
            if self.entry.trim().is_empty() {
                return Err(VfsError::InvalidInput(
                    "manifest must define units or entry".into(),
                ));
            }
            let intent_triggers: Vec<UnitTrigger> = self
                .file_handlers
                .iter()
                .map(|h| UnitTrigger::Intent {
                    id: h.id.clone(),
                    actions: h.actions.clone(),
                    mime_types: h.mime_types.clone(),
                    extensions: h.extensions.clone(),
                })
                .collect();
            let mut units = vec![UnitSpec {
                id: "main".to_owned(),
                kind: UnitKind::Surface,
                entry: self.entry.clone(),
                ui_kit: self.ui_kit,
                launch_mode: self.launch_mode,
                activation: UnitActivation::Manual,
                provides: Vec::new(),
                triggers: intent_triggers,
                wants: Vec::new(),
                after: Vec::new(),
                capabilities: self.capabilities.clone(),
                requested_mounts: self.requested_mounts.clone(),
            }];
            for svc in &self.services {
                units.push(UnitSpec {
                    id: svc.id.clone(),
                    kind: UnitKind::Service,
                    entry: svc.entry.clone(),
                    ui_kit: false,
                    launch_mode: LaunchMode::SingleInstance,
                    activation: UnitActivation::OnDemand,
                    provides: Vec::new(),
                    triggers: Vec::new(),
                    wants: Vec::new(),
                    after: Vec::new(),
                    capabilities: Vec::new(),
                    requested_mounts: Vec::new(),
                });
            }
            self.units = units;
        }

        let mut seen_units = BTreeSet::new();
        for unit in &mut self.units {
            unit.id = unit.id.trim().to_owned();
            if unit.id.is_empty() || !seen_units.insert(unit.id.clone()) {
                return Err(VfsError::InvalidInput(format!(
                    "unit id '{}' must be non-empty and unique",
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
            for mount in &unit.requested_mounts {
                let _ = validate_app_mount_point(&mount.mount_point)?;
                let _ = VfsPath::parse(&mount.space_subpath)?;
            }
            unit.provides = unit
                .provides
                .iter()
                .map(|p| p.trim().to_owned())
                .filter(|p| !p.is_empty())
                .collect();
            for trigger in &mut unit.triggers {
                match trigger {
                    UnitTrigger::Intent {
                        id,
                        actions,
                        mime_types,
                        extensions,
                    } => {
                        if id.trim().is_empty() {
                            return Err(VfsError::InvalidInput(
                                "intent trigger id must not be empty".into(),
                            ));
                        }
                        *actions = normalize_lowercase_list(std::mem::take(actions));
                        *mime_types = normalize_lowercase_list(std::mem::take(mime_types));
                        *extensions = normalize_handler_extensions(std::mem::take(extensions));
                    }
                    UnitTrigger::ServiceConnect { contract } => {
                        if contract.trim().is_empty() {
                            return Err(VfsError::InvalidInput(
                                "service_connect trigger requires contract".into(),
                            ));
                        }
                    }
                    UnitTrigger::VfsChange { mount } => {
                        if mount.trim().is_empty() {
                            return Err(VfsError::InvalidInput(
                                "vfs_change trigger requires mount".into(),
                            ));
                        }
                    }
                    UnitTrigger::Timer { interval_secs } => {
                        if *interval_secs == 0 {
                            return Err(VfsError::InvalidInput(
                                "timer trigger interval_secs must be > 0".into(),
                            ));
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

        // Keep projection fields on AppManifest consistently populated from canonical `units`.
        if let Some(primary) = self.primary_surface_unit().cloned() {
            if self.entry.trim().is_empty() {
                self.entry = primary.entry.clone();
            }
            self.ui_kit = primary.ui_kit;
            self.launch_mode = primary.launch_mode;
        } else if self.entry.trim().is_empty() {
            self.entry = self.units[0].entry.clone();
        }
        self.capabilities = self.all_capabilities();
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
        self.units
            .iter()
            .flat_map(|u| u.capabilities.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn all_requested_mounts(&self) -> Vec<RequestedMount> {
        let mut by_mp: BTreeMap<String, RequestedMount> = BTreeMap::new();
        for m in self.units.iter().flat_map(|u| u.requested_mounts.iter()) {
            by_mp
                .entry(m.mount_point.clone())
                .and_modify(|prev| {
                    prev.writable |= m.writable;
                })
                .or_insert_with(|| m.clone());
        }
        by_mp.into_values().collect()
    }

    pub fn derived_file_handlers(&self) -> Vec<FileHandlerSpec> {
        let mut out = Vec::new();
        for unit in &self.units {
            for trig in &unit.triggers {
                if let UnitTrigger::Intent {
                    id,
                    actions,
                    mime_types,
                    extensions,
                } = trig
                {
                    out.push(FileHandlerSpec {
                        id: id.clone(),
                        actions: actions.clone(),
                        mime_types: mime_types.clone(),
                        extensions: extensions.clone(),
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
        let legacy_triggers: BTreeMap<&str, &[String]> = self
            .services
            .iter()
            .map(|s| (s.id.as_str(), s.triggers.as_slice()))
            .collect();
        self.service_units()
            .into_iter()
            .map(|unit| {
                let mut triggers: Vec<String> = unit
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
                if triggers.is_empty()
                    && let Some(prev) = legacy_triggers.get(unit.id.as_str())
                {
                    triggers = prev.to_vec();
                }
                ServiceSpec {
                    id: unit.id.clone(),
                    entry: unit.entry.clone(),
                    triggers,
                }
            })
            .collect()
    }
}

pub fn validate_app_mount_point(mount_point: &str) -> Result<VfsPath, VfsError> {
    let mp = VfsPath::parse(mount_point)?;
    if mp.is_root() {
        return Err(VfsError::PermissionDenied);
    }
    for reserved in RESERVED_APP_PREFIXES {
        let res_path = VfsPath::parse(reserved)?;
        if mp.strip_prefix(&res_path).is_some() {
            return Err(VfsError::PermissionDenied);
        }
    }
    Ok(mp)
}

#[cfg(not(target_arch = "wasm32"))]
type WalkBoxFuture<'a> = Pin<Box<dyn Future<Output = Result<(), VfsError>> + Send + 'a>>;
#[cfg(target_arch = "wasm32")]
type WalkBoxFuture<'a> = Pin<Box<dyn Future<Output = Result<(), VfsError>> + 'a>>;

pub(crate) async fn collect_tree_entries(
    backend: &dyn VfsBackend,
    rel: &VfsPath,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), VfsError> {
    const MAX_CONCURRENT_READS: usize = 8;

    let prefix = rel.as_str().trim_start_matches('/').to_owned();
    let mut files = Vec::new();
    collect_tree_file_paths(backend, rel, prefix, &mut files).await?;
    files.sort_by(|a, b| a.0.cmp(&b.0));

    out.reserve(files.len());
    for chunk in files.chunks(MAX_CONCURRENT_READS) {
        let mut futs: Vec<_> = chunk
            .iter()
            .map(|(_, path)| Some(backend.read(path)))
            .collect();
        let mut results: Vec<Option<Result<Vec<u8>, VfsError>>> =
            (0..chunk.len()).map(|_| None).collect();

        std::future::poll_fn(|cx| {
            let mut all_done = true;
            for (slot, fut_opt) in results.iter_mut().zip(futs.iter_mut()) {
                if let Some(fut) = fut_opt.as_mut() {
                    match fut.as_mut().poll(cx) {
                        std::task::Poll::Ready(res) => {
                            *slot = Some(res);
                            *fut_opt = None;
                        }
                        std::task::Poll::Pending => {
                            all_done = false;
                        }
                    }
                }
            }
            if all_done {
                std::task::Poll::Ready(())
            } else {
                std::task::Poll::Pending
            }
        })
        .await;

        for ((rel_path, _), res_opt) in chunk.iter().zip(results) {
            let res = res_opt.ok_or_else(|| {
                VfsError::Backend("concurrent VFS read completed without result".into())
            })?;
            out.push((rel_path.clone(), res?));
        }
    }
    Ok(())
}

fn collect_tree_file_paths<'a>(
    backend: &'a dyn VfsBackend,
    dir: &'a VfsPath,
    prefix: String,
    out: &'a mut Vec<(String, VfsPath)>,
) -> WalkBoxFuture<'a> {
    Box::pin(async move {
        let mut entries = backend.readdir(dir).await?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            let child_full = if dir.is_root() {
                VfsPath::parse(&format!("/{}", entry.name))?
            } else {
                dir.join_segment(&entry.name)?
            };
            let child_rel = if prefix.is_empty() {
                entry.name
            } else {
                format!("{prefix}/{}", entry.name)
            };
            if entry.kind == VfsNodeKind::Directory {
                collect_tree_file_paths(backend, &child_full, child_rel, out).await?;
            } else {
                out.push((child_rel, child_full));
            }
        }
        Ok(())
    })
}

/// Deterministically hash every file path and payload inside an app directory.
pub async fn compute_app_tree_hash(
    backend: &dyn VfsBackend,
    app_root: &VfsPath,
) -> Result<[u8; 32], VfsError> {
    let mut files = Vec::new();
    collect_tree_file_paths(backend, app_root, String::new(), &mut files).await?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"noosalt-app-tree-v1\0");
    for (rel, full_path) in files {
        let bytes = backend.read(&full_path).await?;
        hasher.update(b"F\0");
        hasher.update(rel.as_bytes());
        hasher.update(b"\0");
        hasher.update(&(bytes.len() as u64).to_be_bytes());
        hasher.update(&bytes);
        hasher.update(b"\0");
    }
    Ok(*hasher.finalize().as_bytes())
}

/// Build an application inside an ephemeral sandboxed 9P namespace
/// (`/src` ReadOnly `SubtreeBackend`, `/out` ReadWrite `MemoryBackend`).
pub async fn build_app_sandboxed(
    space_backend: Arc<dyn VfsBackend>,
    app_src_path: &VfsPath,
    manifest: &AppManifest,
) -> Result<(Arc<MemoryBackend>, String), VfsError> {
    let src_subtree: Arc<dyn VfsBackend> =
        Arc::new(SubtreeBackend::new(space_backend, app_src_path.clone()));
    let out_mem = Arc::new(MemoryBackend::new());

    let build_ns = Namespace::new();
    build_ns.bind(VfsPath::parse("/src")?, src_subtree, false, "src-ro")?;
    build_ns.bind(VfsPath::parse("/out")?, out_mem.clone(), true, "out-rw")?;

    let mut files = Vec::new();
    let src_root = VfsPath::parse("/src")?;
    let mut queue = vec![src_root];
    let mut dirs_to_create = BTreeSet::new();
    while let Some(cur) = queue.pop() {
        let mut entries = build_ns.readdir(&cur).await?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            let src_child = cur.join_segment(&entry.name)?;
            let rel = src_child
                .strip_prefix(&VfsPath::parse("/src")?)
                .ok_or(VfsError::InvalidPath)?;
            let out_child = if rel.is_root() {
                VfsPath::parse("/out")?
            } else {
                VfsPath::parse("/out")?.join(rel.as_str().trim_start_matches('/'))?
            };
            if entry.kind == VfsNodeKind::Directory {
                dirs_to_create.insert(out_child);
                queue.push(src_child);
            } else {
                let data = build_ns.read(&src_child).await?;
                files.push((out_child, data));
            }
        }
    }
    for dir in dirs_to_create {
        build_ns.mkdir(&dir).await?;
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"noosalt-build-out-v1\0");
    hasher.update(manifest.entry.as_bytes());
    hasher.update(b"\0");
    for (dst, bytes) in files {
        build_ns.write(&dst, &bytes).await?;
        hasher.update(dst.as_str().as_bytes());
        hasher.update(b"\0");
        hasher.update(&bytes);
        hasher.update(b"\0");
    }

    for unit in &manifest.units {
        let unit_out = VfsPath::parse("/out")?.join(&unit.entry)?;
        let _ = build_ns.stat(&unit_out).await?;
    }
    if let Some(ref icon) = manifest.icon {
        let icon_out = VfsPath::parse("/out")?.join(icon)?;
        let _ = build_ns.stat(&icon_out).await?;
    }
    build_ns.invalidate();
    Ok((out_mem, hex::encode(hasher.finalize().as_bytes())))
}

const MAX_ICON_BYTES: usize = 256 * 1024;

/// Determine a web-safe MIME type for an app bundle file served from `/app`.
pub(crate) fn guess_bundle_mime(rel_path: &str, bytes: &[u8]) -> String {
    let file_name = rel_path.rsplit('/').next().unwrap_or(rel_path);
    match crate::content_type::normalize_extension(file_name).as_str() {
        ".html" | ".htm" => "text/html; charset=utf-8".to_owned(),
        ".js" | ".mjs" => "text/javascript; charset=utf-8".to_owned(),
        ".css" => "text/css; charset=utf-8".to_owned(),
        ".json" => "application/json; charset=utf-8".to_owned(),
        ".svg" => "image/svg+xml".to_owned(),
        ".png" => "image/png".to_owned(),
        ".webp" => "image/webp".to_owned(),
        ".jpg" | ".jpeg" => "image/jpeg".to_owned(),
        ".wasm" => "application/wasm".to_owned(),
        ".woff2" => "font/woff2".to_owned(),
        _ => crate::content_type::sniff_content_type(file_name, bytes).mime,
    }
}

/// Read an app's declared icon file (`svg`, `png`, `jpg`/`jpeg`, or `webp`),
/// validate its magic bytes / sanitized SVG structure, and encode it as an
/// isolated `data:` URL suitable for `<img src=...>` or `SvgPicture.memory`.
pub(crate) async fn load_safe_icon_data_url(
    backend: &dyn VfsBackend,
    app_root: &VfsPath,
    icon_rel: Option<&str>,
) -> Option<String> {
    let rel = icon_rel?.trim();
    if rel.is_empty() {
        return None;
    }
    let icon_path = app_root.join(rel).ok()?;
    let file_name = icon_path.file_name().unwrap_or_default();
    let bytes = backend.read(&icon_path).await.ok()?;
    if bytes.is_empty() || bytes.len() > MAX_ICON_BYTES {
        return None;
    }
    crate::space_meta::validate_and_encode_icon(file_name, &bytes)
        .ok()
        .map(|(_, url)| url)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_app_mount_point_rejects_spaces_and_reserved_prefixes() {
        assert_eq!(
            validate_app_mount_point("/spaces").err(),
            Some(VfsError::PermissionDenied)
        );
        assert_eq!(
            validate_app_mount_point("/spaces/001122").err(),
            Some(VfsError::PermissionDenied)
        );
        assert_eq!(
            validate_app_mount_point("/sys/apps").err(),
            Some(VfsError::PermissionDenied)
        );
        assert!(validate_app_mount_point("/space/data").is_ok());
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[test]
    fn compute_app_tree_hash_matches_canonical_lexicographic_format() {
        let mem = Arc::new(MemoryBackend::new());
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        rt.block_on(async {
            mem.mkdir(&VfsPath::parse("/apps").unwrap()).await.unwrap();
            mem.mkdir(&VfsPath::parse("/apps/u.test.hash").unwrap())
                .await
                .unwrap();
            mem.mkdir(&VfsPath::parse("/apps/u.test.hash/a").unwrap())
                .await
                .unwrap();
            mem.write(
                &VfsPath::parse("/apps/u.test.hash/a-b.js").unwrap(),
                b"hyphen-first",
            )
            .await
            .unwrap();
            mem.write(
                &VfsPath::parse("/apps/u.test.hash/a/b.js").unwrap(),
                b"slash-second",
            )
            .await
            .unwrap();
            mem.write(
                &VfsPath::parse("/apps/u.test.hash/manifest.json").unwrap(),
                b"{}",
            )
            .await
            .unwrap();

            let actual =
                compute_app_tree_hash(&*mem, &VfsPath::parse("/apps/u.test.hash").unwrap())
                    .await
                    .unwrap();

            // Canonical expected digest: sorted lexicographically by relative path string.
            let mut hasher = blake3::Hasher::new();
            hasher.update(b"noosalt-app-tree-v1\0");
            for (rel, bytes) in [
                ("a-b.js", &b"hyphen-first"[..]),
                ("a/b.js", &b"slash-second"[..]),
                ("manifest.json", &b"{}"[..]),
            ] {
                hasher.update(b"F\0");
                hasher.update(rel.as_bytes());
                hasher.update(b"\0");
                hasher.update(&(bytes.len() as u64).to_be_bytes());
                hasher.update(bytes);
                hasher.update(b"\0");
            }
            assert_eq!(actual, *hasher.finalize().as_bytes());
        });
    }

    #[test]
    fn unit_trigger_topic_validation_wildcard_matching_and_projection() {
        assert!(validate_event_topic("orders.created", false).is_ok());
        assert!(validate_event_topic("orders.*", true).is_ok());
        assert!(validate_event_topic("*", true).is_ok());
        assert!(validate_event_topic("orders.*", false).is_err());
        assert!(validate_event_topic("*", false).is_err());
        assert!(validate_event_topic("bad..topic", true).is_err());
        assert!(validate_event_topic(".leading", true).is_err());
        assert!(validate_event_topic("with space", true).is_err());

        assert!(topic_pattern_matches("*", "orders.created"));
        assert!(topic_pattern_matches("orders.*", "orders.created"));
        assert!(topic_pattern_matches("orders.*", "orders"));
        assert!(topic_pattern_matches("orders.created", "orders.created"));
        assert!(!topic_pattern_matches("orders.*", "billing.paid"));

        let raw = br#"{
            "schema_version": 1,
            "id": "com.example.worker",
            "name": "Worker",
            "version": "1.0.0",
            "units": [
                {
                    "id": "main",
                    "kind": "surface",
                    "entry": "index.html",
                    "capabilities": ["com.noosalt.event-bus@1"]
                },
                {
                    "id": "bg",
                    "kind": "service",
                    "entry": "worker.js",
                    "activation": "on_demand",
                    "capabilities": ["com.noosalt.event-bus@1", "com.noosalt.service@1:background"],
                    "triggers": [
                        { "kind": "topic", "topic": "orders.*" }
                    ]
                }
            ]
        }"#;
        let parsed = AppManifest::parse_validated(raw, "com.example.worker", false).unwrap();
        assert_eq!(parsed.services.len(), 1);
        assert_eq!(parsed.services[0].id, "bg");
        assert_eq!(parsed.services[0].triggers, vec!["topic:orders.*"]);
    }
}
