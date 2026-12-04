use std::collections::BTreeSet;
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use space_fs::{FsError, FsPath};

use super::{
    CAP_FS_LOCAL, CAP_FS_MOUNT, CAP_IO_HTTP, CAP_IO_MEDIA, CAP_IO_SHELL, CAP_SRV_CONNECT,
    CONTRACT_BUILDER_STATIC, FsGrant, FsMountMode, GrantedCapability, HttpHostPattern, IoGrant,
    LocalizedText, MediaDeviceScope, SpaceMountGrant, SrvGrant,
};
use crate::fs::{SchemaVersionV1, is_kernel_reserved_path};

fn default_builder_contract() -> String {
    CONTRACT_BUILDER_STATIC.to_owned()
}

fn default_mount_path() -> String {
    "/".to_owned()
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
    FsChange {
        mount: String,
    },
    #[serde(rename_all = "camelCase")]
    Timer {
        interval_secs: NonZeroU64,
    },
}

// =============================================================================
// Manifest Declarative Capability Envelopes (`package.json`)
// =============================================================================

/// Typed argument payload for `fs:mount`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SpaceMountArgs {
    #[serde(default = "default_mount_path")]
    pub path: String,
    #[serde(default)]
    pub mode: FsMountMode,
}

impl Default for SpaceMountArgs {
    fn default() -> Self {
        Self {
            path: default_mount_path(),
            mode: FsMountMode::Ro,
        }
    }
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
    FsMount(SpaceMountArgs),
    FsLocal,
    SrvConnect(SrvConnectArgs),
    IoHttp(IoHttpArgs),
    IoMedia(IoMediaArgs),
    IoShell,
}

impl CapabilityKind {
    pub const fn id(&self) -> &'static str {
        match self {
            Self::FsMount(_) => CAP_FS_MOUNT,
            Self::FsLocal => CAP_FS_LOCAL,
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
            CapabilityKind::FsMount(args) => SerializeCapabilityEnvelope {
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
            CapabilityKind::FsLocal | CapabilityKind::IoShell => {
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
            CAP_FS_MOUNT => CapabilityKind::FsMount(parse_optional_args(id, raw.arguments)?),
            CAP_FS_LOCAL => {
                reject_unexpected_args(id, raw.arguments)?;
                CapabilityKind::FsLocal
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
    pub fn expanded_grants(&self) -> Result<Vec<GrantedCapability>, FsError> {
        match &self.kind {
            CapabilityKind::FsMount(args) => {
                let path = FsPath::parse(&args.path)?;
                if is_kernel_reserved_path(&path) {
                    return Err(FsError::InvalidInput(format!(
                        "capability '{CAP_FS_MOUNT}' cannot target kernel-reserved path '{}'",
                        path.as_str()
                    )));
                }
                Ok(vec![GrantedCapability::Fs(FsGrant::Space(
                    SpaceMountGrant {
                        path,
                        mode: args.mode,
                    },
                ))])
            }
            CapabilityKind::FsLocal => Ok(vec![GrantedCapability::Fs(FsGrant::LocalRead)]),
            CapabilityKind::SrvConnect(args) => {
                if args.contracts.is_empty() {
                    return Err(FsError::InvalidInput(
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
                    return Err(FsError::InvalidInput(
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
    pub fn granted_capabilities(&self) -> Result<BTreeSet<GrantedCapability>, FsError> {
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
    pub file_handlers: Vec<FileHandlerSpec>,
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
}
