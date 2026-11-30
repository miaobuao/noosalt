use std::collections::BTreeSet;
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use space_vfs::{VfsError, VfsPath};

use super::{
    CAP_IO_HTTP, CAP_IO_MEDIA, CAP_IO_SHELL, CAP_SRV_CONNECT, CAP_VFS_LOCAL, CAP_VFS_MOUNT,
    CONTRACT_BUILDER_STATIC, DomainKind, GrantedCapability, HttpHostPattern, IoGrant,
    LocalizedText, MediaDeviceScope, SpaceMountGrant, SpaceScope, SpaceTreeNode, SpaceTreeNodeKind,
    SrvGrant, VfsGrant, VfsMountMode,
};
use crate::vfs::SchemaVersionV1;

fn default_builder_contract() -> String {
    CONTRACT_BUILDER_STATIC.to_owned()
}

fn default_max_files() -> u32 {
    1
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchType {
    #[default]
    Singleton,
    Specified,
    Multiton,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfaceRole {
    #[default]
    Toplevel,
    Layer,
    Embed,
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
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentTargetKind {
    #[default]
    File,
    Bundle,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum UnitTrigger {
    #[serde(rename_all = "camelCase")]
    Intent {
        id: String,
        #[serde(default)]
        target_kind: IntentTargetKind,
        #[serde(default)]
        actions: Vec<String>,
        #[serde(default)]
        mime_types: Vec<String>,
        #[serde(default)]
        extensions: Vec<String>,
        #[serde(default = "default_max_files")]
        max_files: u32,
    },
    ServiceConnect {
        contract: String,
    },
    VfsChange {
        mount: String,
    },
    #[serde(rename_all = "camelCase")]
    Timer {
        interval_secs: NonZeroU64,
    },
    Topic {
        topic: String,
    },
}

// =============================================================================
// Manifest Declarative Capability Envelopes (`package.json`)
// =============================================================================

/// Typed argument payload for `vfs:mount`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpaceMountArgs {
    #[serde(default)]
    pub scope: SpaceScope,
    pub node: SpaceTreeNodeKind,
    #[serde(default)]
    pub mode: VfsMountMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount_point: Option<String>,
}

/// Typed argument payload for `srv:connect`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SrvConnectArgs {
    pub contracts: Vec<String>,
}

/// Typed argument payload for `io:http`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IoHttpArgs {
    pub hosts: Vec<String>,
}

/// Typed argument payload for `io:media`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct IoMediaArgs {
    #[serde(default)]
    pub scope: MediaDeviceScope,
}

/// Strongly typed declarative capability payload covering the 3 capability planes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CapabilityKind {
    VfsMount(SpaceMountArgs),
    VfsLocal,
    SrvConnect(SrvConnectArgs),
    IoHttp(IoHttpArgs),
    IoMedia(IoMediaArgs),
    IoShell,
}

impl CapabilityKind {
    pub const fn id(&self) -> &'static str {
        match self {
            Self::VfsMount(_) => CAP_VFS_MOUNT,
            Self::VfsLocal => CAP_VFS_LOCAL,
            Self::SrvConnect(_) => CAP_SRV_CONNECT,
            Self::IoHttp(_) => CAP_IO_HTTP,
            Self::IoMedia(_) => CAP_IO_MEDIA,
            Self::IoShell => CAP_IO_SHELL,
        }
    }
}

/// Adjacently tagged declarative capability entry in `package.json`:
/// `{ "id": "<capability-id>", "arguments"?: { ... }, "reason"?: { ... } }`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityGrantSpec {
    pub kind: CapabilityKind,
    pub reason: Option<LocalizedText>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RawCapabilityEnvelope {
    id: String,
    #[serde(default)]
    arguments: Option<serde_json::Value>,
    #[serde(default)]
    reason: Option<LocalizedText>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SerializeCapabilityEnvelope<'a, T: Serialize> {
    id: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    arguments: Option<&'a T>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'a LocalizedText>,
}

impl Serialize for CapabilityGrantSpec {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let id = self.kind.id();
        let reason = self.reason.as_ref();
        match &self.kind {
            CapabilityKind::VfsMount(args) => SerializeCapabilityEnvelope {
                id,
                arguments: Some(args),
                reason,
            }
            .serialize(serializer),
            CapabilityKind::SrvConnect(args) => SerializeCapabilityEnvelope {
                id,
                arguments: Some(args),
                reason,
            }
            .serialize(serializer),
            CapabilityKind::IoHttp(args) => SerializeCapabilityEnvelope {
                id,
                arguments: Some(args),
                reason,
            }
            .serialize(serializer),
            CapabilityKind::IoMedia(args) => SerializeCapabilityEnvelope {
                id,
                arguments: Some(args),
                reason,
            }
            .serialize(serializer),
            CapabilityKind::VfsLocal | CapabilityKind::IoShell => {
                SerializeCapabilityEnvelope::<()> {
                    id,
                    arguments: None,
                    reason,
                }
                .serialize(serializer)
            }
        }
    }
}

fn parse_required_args<T: for<'de> Deserialize<'de>, E: serde::de::Error>(
    id: &str,
    raw: Option<serde_json::Value>,
) -> Result<T, E> {
    let val =
        raw.ok_or_else(|| E::custom(format!("capability '{id}' requires an 'arguments' object")))?;
    serde_json::from_value(val)
        .map_err(|e| E::custom(format!("invalid arguments for capability '{id}': {e}")))
}

fn parse_optional_args<T: Default + for<'de> Deserialize<'de>, E: serde::de::Error>(
    id: &str,
    raw: Option<serde_json::Value>,
) -> Result<T, E> {
    match raw {
        Some(val) => serde_json::from_value(val)
            .map_err(|e| E::custom(format!("invalid arguments for capability '{id}': {e}"))),
        None => Ok(T::default()),
    }
}

fn reject_unexpected_args<E: serde::de::Error>(
    id: &str,
    raw: Option<serde_json::Value>,
) -> Result<(), E> {
    if raw.is_some() {
        return Err(E::custom(format!(
            "capability '{id}' does not accept 'arguments'"
        )));
    }
    Ok(())
}

impl<'de> Deserialize<'de> for CapabilityGrantSpec {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;
        let raw = RawCapabilityEnvelope::deserialize(deserializer)?;
        let id = raw.id.trim();
        let kind = match id {
            CAP_VFS_MOUNT => CapabilityKind::VfsMount(parse_required_args(id, raw.arguments)?),
            CAP_VFS_LOCAL => {
                reject_unexpected_args(id, raw.arguments)?;
                CapabilityKind::VfsLocal
            }
            CAP_SRV_CONNECT => CapabilityKind::SrvConnect(parse_required_args(id, raw.arguments)?),
            CAP_IO_HTTP => CapabilityKind::IoHttp(parse_required_args(id, raw.arguments)?),
            CAP_IO_MEDIA => CapabilityKind::IoMedia(parse_optional_args(id, raw.arguments)?),
            CAP_IO_SHELL => {
                reject_unexpected_args(id, raw.arguments)?;
                CapabilityKind::IoShell
            }
            other => {
                return Err(D::Error::custom(format!(
                    "unknown or disallowed capability '{other}'"
                )));
            }
        };
        Ok(Self {
            kind,
            reason: raw.reason,
        })
    }
}

impl CapabilityGrantSpec {
    pub const fn id(&self) -> &'static str {
        self.kind.id()
    }

    /// Expands a validated manifest capability entry into its canonical atomic [`GrantedCapability`] set.
    pub fn expanded_grants(&self) -> Result<Vec<GrantedCapability>, VfsError> {
        match &self.kind {
            CapabilityKind::VfsMount(args) => {
                let node = match args.node {
                    SpaceTreeNodeKind::Files => {
                        let subpath = match args.subpath.as_deref() {
                            Some(raw) => {
                                let p = VfsPath::parse(raw)?;
                                (!p.is_root()).then_some(p)
                            }
                            None => None,
                        };
                        SpaceTreeNode::Files { subpath }
                    }
                    SpaceTreeNodeKind::OwnData => SpaceTreeNode::OwnData,
                    SpaceTreeNodeKind::Apps => SpaceTreeNode::Apps,
                    SpaceTreeNodeKind::Members => SpaceTreeNode::Members,
                    SpaceTreeNodeKind::Root => SpaceTreeNode::Root,
                };
                Ok(vec![GrantedCapability::Vfs(VfsGrant::Space(
                    SpaceMountGrant {
                        scope: args.scope,
                        node,
                        mode: args.mode,
                    },
                ))])
            }
            CapabilityKind::VfsLocal => Ok(vec![GrantedCapability::Vfs(VfsGrant::LocalRead)]),
            CapabilityKind::SrvConnect(args) => {
                if args.contracts.is_empty() {
                    return Err(VfsError::InvalidInput(
                        "srv:connect requires a non-empty contracts list".into(),
                    ));
                }
                let mut out = Vec::with_capacity(args.contracts.len());
                for raw in &args.contracts {
                    out.push(GrantedCapability::Srv(SrvGrant::parse_contract(raw)?));
                }
                Ok(out)
            }
            CapabilityKind::IoHttp(args) => {
                if args.hosts.is_empty() {
                    return Err(VfsError::InvalidInput(
                        "io:http requires a non-empty hosts list".into(),
                    ));
                }
                let mut out = Vec::with_capacity(args.hosts.len());
                for raw in &args.hosts {
                    out.push(GrantedCapability::Io(IoGrant::Http(
                        HttpHostPattern::parse(raw)?,
                    )));
                }
                Ok(out)
            }
            CapabilityKind::IoMedia(args) => {
                Ok(vec![GrantedCapability::Io(IoGrant::Media(args.scope))])
            }
            CapabilityKind::IoShell => Ok(vec![GrantedCapability::Io(IoGrant::Shell)]),
        }
    }

    pub fn current_space_files_mount(&self) -> Option<RequestedMount> {
        let CapabilityKind::VfsMount(args) = &self.kind else {
            return None;
        };
        if args.scope != SpaceScope::Current || args.node != SpaceTreeNodeKind::Files {
            return None;
        }
        Some(RequestedMount {
            mount_point: args
                .mount_point
                .clone()
                .unwrap_or_else(|| "/space".to_owned()),
            space_subpath: args.subpath.clone().unwrap_or_else(|| "/".to_owned()),
            writable: args.mode.is_writable(),
            reason: self.reason.clone(),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RequestedMount {
    pub mount_point: String,
    pub space_subpath: String,
    pub writable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<LocalizedText>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApprovedMount {
    pub mount_point: String,
    pub space_subpath: String,
    pub writable: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileHandlerSpec {
    pub id: String,
    #[serde(default)]
    pub target_kind: IntentTargetKind,
    #[serde(default)]
    pub actions: Vec<String>,
    #[serde(default)]
    pub mime_types: Vec<String>,
    #[serde(default)]
    pub extensions: Vec<String>,
    #[serde(default = "default_max_files")]
    pub max_files: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServiceSpec {
    pub id: String,
    pub entry: String,
    #[serde(default)]
    pub triggers: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UnitSpec {
    pub id: String,
    #[serde(default)]
    pub kind: UnitKind,
    pub entry: String,
    #[serde(default)]
    pub ui_kit: bool,
    #[serde(default)]
    pub launch_type: LaunchType,
    #[serde(default)]
    pub role: SurfaceRole,
    #[serde(default)]
    pub exported: bool,
    #[serde(default)]
    pub activation: UnitActivation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_duration_secs: Option<u64>,
    #[serde(default)]
    pub provides: Vec<String>,
    #[serde(default)]
    pub capabilities: Vec<CapabilityGrantSpec>,
    #[serde(default)]
    pub triggers: Vec<UnitTrigger>,
    #[serde(default)]
    pub wants: Vec<String>,
    #[serde(default)]
    pub after: Vec<String>,
}

impl UnitSpec {
    pub fn granted_capabilities(&self) -> Result<BTreeSet<GrantedCapability>, VfsError> {
        let mut out = BTreeSet::new();
        for cap in &self.capabilities {
            for grant in cap.expanded_grants()? {
                out.insert(grant);
            }
        }
        Ok(out)
    }

    pub fn capability_keys(&self) -> Vec<String> {
        self.granted_capabilities()
            .unwrap_or_default()
            .into_iter()
            .map(|g| g.to_key())
            .collect()
    }

    pub fn http_hosts(&self) -> Vec<String> {
        self.capabilities
            .iter()
            .filter_map(|c| match &c.kind {
                CapabilityKind::IoHttp(args) => Some(args.hosts.iter().cloned()),
                _ => None,
            })
            .flatten()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    pub fn requested_mounts(&self) -> Vec<RequestedMount> {
        self.capabilities
            .iter()
            .filter_map(CapabilityGrantSpec::current_space_files_mount)
            .collect()
    }

    pub fn has_own_data_mount(&self) -> Option<VfsMountMode> {
        let mut best: Option<VfsMountMode> = None;
        for cap in &self.capabilities {
            if let Ok(grants) = cap.expanded_grants() {
                for grant in grants {
                    if let GrantedCapability::Vfs(VfsGrant::Space(SpaceMountGrant {
                        scope: SpaceScope::Current,
                        node: SpaceTreeNode::OwnData,
                        mode,
                    })) = grant
                    {
                        best = Some(match best {
                            Some(prev) => prev.max(mode),
                            None => mode,
                        });
                    }
                }
            }
        }
        best
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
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
    #[serde(default)]
    pub schema_version: SchemaVersionV1,
    pub id: String,
    pub name: LocalizedText,
    pub version: String,
    pub icon: String,
    #[serde(default)]
    pub scope: DomainKind,
    #[serde(default)]
    pub description: Option<LocalizedText>,
    pub entry: String,
    #[serde(default)]
    pub ui_kit: bool,
    #[serde(default)]
    pub launch_type: LaunchType,
    pub units: Vec<UnitSpec>,
    #[serde(default)]
    pub build: Option<AppBuildSpec>,
    // Derived summary caches for convenient callers:
    #[serde(default)]
    pub capabilities: Vec<String>,
    #[serde(default)]
    pub requested_mounts: Vec<RequestedMount>,
    #[serde(default)]
    pub file_handlers: Vec<FileHandlerSpec>,
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
}
