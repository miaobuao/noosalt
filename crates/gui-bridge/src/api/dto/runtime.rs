use std::collections::HashMap;
use std::num::NonZeroU16;

use space_os::runtime_services::model;

use super::vfs::VfsMountDto;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppMountSpecDto {
    pub mount_point: String,
    pub space_subpath: String,
    pub writable: bool,
}

impl From<model::AppMountSpec> for AppMountSpecDto {
    fn from(v: model::AppMountSpec) -> Self {
        Self {
            mount_point: v.mount_point,
            space_subpath: v.space_subpath,
            writable: v.writable,
        }
    }
}

impl From<AppMountSpecDto> for model::AppMountSpec {
    fn from(v: AppMountSpecDto) -> Self {
        Self {
            mount_point: v.mount_point,
            space_subpath: v.space_subpath,
            writable: v.writable,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaunchTypeDto {
    Singleton,
    Specified,
    Multiton,
}

impl From<model::LaunchTypeKind> for LaunchTypeDto {
    fn from(v: model::LaunchTypeKind) -> Self {
        match v {
            model::LaunchTypeKind::Singleton => Self::Singleton,
            model::LaunchTypeKind::Specified => Self::Specified,
            model::LaunchTypeKind::Multiton => Self::Multiton,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainKindDto {
    Space,
    Home,
}

impl From<model::DomainKindInfo> for DomainKindDto {
    fn from(v: model::DomainKindInfo) -> Self {
        match v {
            model::DomainKindInfo::Space => Self::Space,
            model::DomainKindInfo::Home => Self::Home,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessKindDto {
    Gui,
    Service,
}

impl From<model::ProcessKindInfo> for ProcessKindDto {
    fn from(v: model::ProcessKindInfo) -> Self {
        match v {
            model::ProcessKindInfo::Gui => Self::Gui,
            model::ProcessKindInfo::Service => Self::Service,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PackageInstallStatusDto {
    NotInstalled,
    Installed,
    UpdateAvailable,
}

impl From<model::PackageInstallStatusKind> for PackageInstallStatusDto {
    fn from(v: model::PackageInstallStatusKind) -> Self {
        match v {
            model::PackageInstallStatusKind::NotInstalled => Self::NotInstalled,
            model::PackageInstallStatusKind::Installed => Self::Installed,
            model::PackageInstallStatusKind::UpdateAvailable => Self::UpdateAvailable,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FileHandlerDto {
    pub id: String,
    pub actions: Vec<String>,
    pub mime_types: Vec<String>,
    pub extensions: Vec<String>,
}

impl From<model::FileHandlerInfo> for FileHandlerDto {
    fn from(v: model::FileHandlerInfo) -> Self {
        Self {
            id: v.id,
            actions: v.actions,
            mime_types: v.mime_types,
            extensions: v.extensions,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceSpecDto {
    pub id: String,
    pub entry: String,
    pub triggers: Vec<String>,
}

impl From<model::ServiceSpecInfo> for ServiceSpecDto {
    fn from(v: model::ServiceSpecInfo) -> Self {
        Self {
            id: v.id,
            entry: v.entry,
            triggers: v.triggers,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TargetKindDto {
    SessionGraphical,
    SessionRescue,
}

impl From<TargetKindDto> for model::TargetKindInfo {
    fn from(v: TargetKindDto) -> Self {
        match v {
            TargetKindDto::SessionGraphical => Self::SessionGraphical,
            TargetKindDto::SessionRescue => Self::SessionRescue,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaunchedInstanceResultDto {
    pub launched: Option<LaunchedProcessDto>,
    pub event_json: String,
}

impl From<model::LaunchedInstanceResultInfo> for LaunchedInstanceResultDto {
    fn from(v: model::LaunchedInstanceResultInfo) -> Self {
        Self {
            launched: v.launched.map(Into::into),
            event_json: v.event_json,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnitKindDto {
    Surface,
    Service,
    Oneshot,
}

impl From<model::UnitKindInfo> for UnitKindDto {
    fn from(v: model::UnitKindInfo) -> Self {
        match v {
            model::UnitKindInfo::Surface => Self::Surface,
            model::UnitKindInfo::Service => Self::Service,
            model::UnitKindInfo::Oneshot => Self::Oneshot,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UnitActivationDto {
    Manual,
    OnDemand,
}

impl From<model::UnitActivationInfo> for UnitActivationDto {
    fn from(v: model::UnitActivationInfo) -> Self {
        match v {
            model::UnitActivationInfo::Manual => Self::Manual,
            model::UnitActivationInfo::OnDemand => Self::OnDemand,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnitSummaryDto {
    pub id: String,
    pub kind: UnitKindDto,
    pub activation: UnitActivationDto,
    pub launch_type: LaunchTypeDto,
    pub exported: bool,
    pub provides: Vec<String>,
}

impl From<model::UnitSummaryInfo> for UnitSummaryDto {
    fn from(v: model::UnitSummaryInfo) -> Self {
        Self {
            id: v.id,
            kind: v.kind.into(),
            activation: v.activation.into(),
            launch_type: v.launch_type.into(),
            exported: v.exported,
            provides: v.provides,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum PackageAvailabilityDto {
    Global,
    #[default]
    SpaceScoped,
}

impl From<model::PackageAvailabilityKind> for PackageAvailabilityDto {
    fn from(v: model::PackageAvailabilityKind) -> Self {
        match v {
            model::PackageAvailabilityKind::Global => Self::Global,
            model::PackageAvailabilityKind::SpaceScoped => Self::SpaceScoped,
        }
    }
}

impl From<PackageAvailabilityDto> for model::PackageAvailabilityKind {
    fn from(v: PackageAvailabilityDto) -> Self {
        match v {
            PackageAvailabilityDto::Global => Self::Global,
            PackageAvailabilityDto::SpaceScoped => Self::SpaceScoped,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageSummaryDto {
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub name: HashMap<String, String>,
    pub version: String,
    pub entry: String,
    pub icon_data_url: Option<String>,
    pub scope: DomainKindDto,
    pub description: Option<HashMap<String, String>>,
    pub ui_kit: bool,
    pub launch_type: LaunchTypeDto,
    pub availability: PackageAvailabilityDto,
    pub source_path: String,
    pub install_status: PackageInstallStatusDto,
    pub installed_hash_hex: Option<String>,
    pub source_hash_hex: Option<String>,
    pub permission_set_hash_hex: Option<String>,
    pub http_hosts: Vec<String>,
    pub requested_mounts: Vec<AppMountSpecDto>,
    pub approved_mounts: Vec<AppMountSpecDto>,
    pub mount_reasons: HashMap<String, HashMap<String, String>>,
    pub requested_capabilities: Vec<String>,
    pub approved_capabilities: Vec<String>,
    pub capability_reasons: HashMap<String, HashMap<String, String>>,
    pub file_handlers: Vec<FileHandlerDto>,
    pub services: Vec<ServiceSpecDto>,
    pub provides: Vec<String>,
    pub units: Vec<UnitSummaryDto>,
}

impl From<model::PackageSummaryInfo> for PackageSummaryDto {
    fn from(v: model::PackageSummaryInfo) -> Self {
        Self {
            app_id: v.app_id,
            source_space_hex: v.source_space_hex,
            name: v.name.into_iter().collect(),
            version: v.version,
            entry: v.entry,
            icon_data_url: v.icon_data_url,
            scope: v.scope.into(),
            description: v.description.map(|m| m.into_iter().collect()),
            ui_kit: v.ui_kit,
            launch_type: v.launch_type.into(),
            availability: v.availability.into(),
            source_path: v.source_path,
            install_status: v.install_status.into(),
            installed_hash_hex: v.installed_hash_hex,
            source_hash_hex: v.source_hash_hex,
            permission_set_hash_hex: v.permission_set_hash_hex,
            http_hosts: v.http_hosts,
            requested_mounts: v.requested_mounts.into_iter().map(Into::into).collect(),
            approved_mounts: v.approved_mounts.into_iter().map(Into::into).collect(),
            mount_reasons: v
                .mount_reasons
                .into_iter()
                .map(|(k, m)| (k, m.into_iter().collect()))
                .collect(),
            requested_capabilities: v.requested_capabilities,
            approved_capabilities: v.approved_capabilities,
            capability_reasons: v
                .capability_reasons
                .into_iter()
                .map(|(k, m)| (k, m.into_iter().collect()))
                .collect(),
            file_handlers: v.file_handlers.into_iter().map(Into::into).collect(),
            services: v.services.into_iter().map(Into::into).collect(),
            provides: v.provides,
            units: v.units.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LaunchOriginDto {
    Sidebar,
    DerivedIntent,
    Launcher,
    Companion,
    SystemRestore,
}

impl From<LaunchOriginDto> for model::LaunchOriginKind {
    fn from(v: LaunchOriginDto) -> Self {
        match v {
            LaunchOriginDto::Sidebar => Self::Sidebar,
            LaunchOriginDto::DerivedIntent => Self::DerivedIntent,
            LaunchOriginDto::Launcher => Self::Launcher,
            LaunchOriginDto::Companion => Self::Companion,
            LaunchOriginDto::SystemRestore => Self::SystemRestore,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenActionDto {
    View,
    Edit,
}

impl From<model::OpenActionKind> for OpenActionDto {
    fn from(v: model::OpenActionKind) -> Self {
        match v {
            model::OpenActionKind::View => Self::View,
            model::OpenActionKind::Edit => Self::Edit,
        }
    }
}

impl From<OpenActionDto> for model::OpenActionKind {
    fn from(v: OpenActionDto) -> Self {
        match v {
            OpenActionDto::View => Self::View,
            OpenActionDto::Edit => Self::Edit,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HandleResourceKindDto {
    File,
    Directory,
}

impl From<model::HandleResourceKindInfo> for HandleResourceKindDto {
    fn from(v: model::HandleResourceKindInfo) -> Self {
        match v {
            model::HandleResourceKindInfo::File => Self::File,
            model::HandleResourceKindInfo::Directory => Self::Directory,
        }
    }
}

impl From<HandleResourceKindDto> for model::HandleResourceKindInfo {
    fn from(v: HandleResourceKindDto) -> Self {
        match v {
            HandleResourceKindDto::File => Self::File,
            HandleResourceKindDto::Directory => Self::Directory,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpSchemeDto {
    Http,
    Https,
}

impl From<model::HttpSchemeKind> for HttpSchemeDto {
    fn from(v: model::HttpSchemeKind) -> Self {
        match v {
            model::HttpSchemeKind::Http => Self::Http,
            model::HttpSchemeKind::Https => Self::Https,
        }
    }
}

impl From<HttpSchemeDto> for model::HttpSchemeKind {
    fn from(v: HttpSchemeDto) -> Self {
        match v {
            HttpSchemeDto::Http => Self::Http,
            HttpSchemeDto::Https => Self::Https,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenTargetDto {
    pub handle_id: String,
    pub path: String,
    pub display_path: String,
    pub name: String,
    pub mime: String,
    pub action: OpenActionDto,
    pub writable: bool,
}

impl From<model::OpenTargetInfo> for OpenTargetDto {
    fn from(v: model::OpenTargetInfo) -> Self {
        Self {
            handle_id: v.handle_id,
            path: v.path,
            display_path: v.display_path,
            name: v.name,
            mime: v.mime,
            action: v.action.into(),
            writable: v.writable,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AppBundleFileDto {
    pub path: String,
    pub mime: String,
    pub bytes: Vec<u8>,
}

impl From<model::AppBundleFileInfo> for AppBundleFileDto {
    fn from(v: model::AppBundleFileInfo) -> Self {
        Self {
            path: v.path,
            mime: v.mime,
            bytes: v.bytes,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LaunchedProcessDto {
    pub pid: u64,
    pub ppid: Option<u64>,
    pub kind: ProcessKindDto,
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub name: HashMap<String, String>,
    pub icon_data_url: Option<String>,
    pub scope: DomainKindDto,
    pub ui_kit: bool,
    pub launch_type: LaunchTypeDto,
    pub tree_hash_hex: String,
    pub entry_path: String,
    pub entry_html: String,
    pub app_files: Vec<AppBundleFileDto>,
    pub mounts: Vec<VfsMountDto>,
    pub capabilities: Vec<String>,
    pub http_hosts: Vec<String>,
}

impl From<model::LaunchedProcessInfo> for LaunchedProcessDto {
    fn from(v: model::LaunchedProcessInfo) -> Self {
        Self {
            pid: v.pid,
            ppid: v.ppid,
            kind: v.kind.into(),
            app_id: v.app_id,
            source_space_hex: v.source_space_hex,
            name: v.name.into_iter().collect(),
            icon_data_url: v.icon_data_url,
            scope: v.scope.into(),
            ui_kit: v.ui_kit,
            launch_type: v.launch_type.into(),
            tree_hash_hex: v.tree_hash_hex,
            entry_path: v.entry_path,
            entry_html: v.entry_html,
            app_files: v.app_files.into_iter().map(Into::into).collect(),
            mounts: v.mounts.into_iter().map(Into::into).collect(),
            capabilities: v.capabilities,
            http_hosts: v.http_hosts,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BindingScopeDto {
    Global,
    Space,
}

impl From<model::BindingScopeKind> for BindingScopeDto {
    fn from(v: model::BindingScopeKind) -> Self {
        match v {
            model::BindingScopeKind::Global => Self::Global,
            model::BindingScopeKind::Space => Self::Space,
        }
    }
}

impl From<BindingScopeDto> for model::BindingScopeKind {
    fn from(v: BindingScopeDto) -> Self {
        match v {
            BindingScopeDto::Global => Self::Global,
            BindingScopeDto::Space => Self::Space,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BindingMatchKindDto {
    Contract,
    Extension,
    MimeExact,
    MimeFamily,
}

impl From<model::BindingMatchKindInfo> for BindingMatchKindDto {
    fn from(v: model::BindingMatchKindInfo) -> Self {
        match v {
            model::BindingMatchKindInfo::Contract => Self::Contract,
            model::BindingMatchKindInfo::Extension => Self::Extension,
            model::BindingMatchKindInfo::MimeExact => Self::MimeExact,
            model::BindingMatchKindInfo::MimeFamily => Self::MimeFamily,
        }
    }
}

impl From<BindingMatchKindDto> for model::BindingMatchKindInfo {
    fn from(v: BindingMatchKindDto) -> Self {
        match v {
            BindingMatchKindDto::Contract => Self::Contract,
            BindingMatchKindDto::Extension => Self::Extension,
            BindingMatchKindDto::MimeExact => Self::MimeExact,
            BindingMatchKindDto::MimeFamily => Self::MimeFamily,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenHandlerMatchTierDto {
    Exact,
    Family,
    Fallback,
}

impl From<model::OpenHandlerMatchTierKind> for OpenHandlerMatchTierDto {
    fn from(v: model::OpenHandlerMatchTierKind) -> Self {
        match v {
            model::OpenHandlerMatchTierKind::Exact => Self::Exact,
            model::OpenHandlerMatchTierKind::Family => Self::Family,
            model::OpenHandlerMatchTierKind::Fallback => Self::Fallback,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenHandlerCandidateDto {
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub name: HashMap<String, String>,
    pub icon_data_url: Option<String>,
    pub handler_id: String,
    pub tier: OpenHandlerMatchTierDto,
    pub match_reason: String,
}

impl From<model::OpenHandlerCandidateInfo> for OpenHandlerCandidateDto {
    fn from(v: model::OpenHandlerCandidateInfo) -> Self {
        Self {
            app_id: v.app_id,
            source_space_hex: v.source_space_hex,
            name: v.name.into_iter().collect(),
            icon_data_url: v.icon_data_url,
            handler_id: v.handler_id,
            tier: v.tier.into(),
            match_reason: v.match_reason,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HttpHostPolicyDecisionKindDto {
    Allowed,
    RequiresApproval,
    Denied,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HttpHostPolicyDecisionDto {
    pub kind: HttpHostPolicyDecisionKindDto,
    pub is_explicit_loopback: bool,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub scheme: Option<HttpSchemeDto>,
    pub reason: Option<String>,
}

impl From<model::HttpHostPolicyDecision> for HttpHostPolicyDecisionDto {
    fn from(v: model::HttpHostPolicyDecision) -> Self {
        match v {
            model::HttpHostPolicyDecision::Allowed {
                is_explicit_loopback,
            } => Self {
                kind: HttpHostPolicyDecisionKindDto::Allowed,
                is_explicit_loopback,
                host: None,
                port: None,
                scheme: None,
                reason: None,
            },
            model::HttpHostPolicyDecision::RequiresApproval { host, port, scheme } => Self {
                kind: HttpHostPolicyDecisionKindDto::RequiresApproval,
                is_explicit_loopback: false,
                host: Some(host),
                port: Some(port.get()),
                scheme: Some(scheme.into()),
                reason: None,
            },
            model::HttpHostPolicyDecision::Denied { reason } => Self {
                kind: HttpHostPolicyDecisionKindDto::Denied,
                is_explicit_loopback: false,
                host: None,
                port: None,
                scheme: None,
                reason: Some(reason),
            },
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PickedHandleDto {
    pub handle_id: String,
    pub kind: HandleResourceKindDto,
    pub path: String,
    pub display_name: String,
    pub writable: bool,
    pub persistent: bool,
    pub space_hex: Option<String>,
    pub size: Option<u64>,
}

impl From<model::PickedHandleInfo> for PickedHandleDto {
    fn from(v: model::PickedHandleInfo) -> Self {
        Self {
            handle_id: v.handle_id,
            kind: v.kind.into(),
            path: v.path,
            display_name: v.display_name,
            writable: v.writable,
            persistent: v.persistent,
            space_hex: v.space_hex,
            size: v.size,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PickedHandleOutcomeDto {
    pub handle: PickedHandleDto,
    pub mounts: Vec<VfsMountDto>,
}

impl From<model::PickedHandleOutcomeInfo> for PickedHandleOutcomeDto {
    fn from(v: model::PickedHandleOutcomeInfo) -> Self {
        Self {
            handle: v.handle.into(),
            mounts: v.mounts.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PermissionTargetKindDto {
    Capability,
    HttpEndpoint,
    Handle,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PermissionTargetDto {
    pub kind: PermissionTargetKindDto,
    pub key: Option<String>,
    pub scheme: Option<HttpSchemeDto>,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub handle_id: Option<String>,
}

impl TryFrom<PermissionTargetDto> for model::PermissionTargetInput {
    type Error = space_os::runtime_services::ClientError;

    fn try_from(v: PermissionTargetDto) -> Result<Self, Self::Error> {
        match v.kind {
            PermissionTargetKindDto::Capability => {
                let key = v.key.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                    space_os::runtime_services::ClientError::invalid_input(
                        "capability key is required",
                    )
                })?;
                Ok(Self::Capability { key })
            }
            PermissionTargetKindDto::HttpEndpoint => {
                let scheme = v
                    .scheme
                    .ok_or_else(|| {
                        space_os::runtime_services::ClientError::invalid_input(
                            "httpEndpoint scheme is required",
                        )
                    })?
                    .into();
                let host = v.host.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
                    space_os::runtime_services::ClientError::invalid_input(
                        "httpEndpoint host is required",
                    )
                })?;
                let port = v.port.and_then(NonZeroU16::new).ok_or_else(|| {
                    space_os::runtime_services::ClientError::invalid_input(
                        "httpEndpoint port must be non-zero",
                    )
                })?;
                Ok(Self::HttpEndpoint { scheme, host, port })
            }
            PermissionTargetKindDto::Handle => {
                let handle_id = v
                    .handle_id
                    .filter(|s| !s.trim().is_empty())
                    .ok_or_else(|| {
                        space_os::runtime_services::ClientError::invalid_input(
                            "handle_id is required",
                        )
                    })?;
                Ok(Self::Handle { handle_id })
            }
        }
    }
}

impl From<model::PermissionTargetInput> for PermissionTargetDto {
    fn from(v: model::PermissionTargetInput) -> Self {
        match v {
            model::PermissionTargetInput::Capability { key } => Self {
                kind: PermissionTargetKindDto::Capability,
                key: Some(key),
                scheme: None,
                host: None,
                port: None,
                handle_id: None,
            },
            model::PermissionTargetInput::HttpEndpoint { scheme, host, port } => Self {
                kind: PermissionTargetKindDto::HttpEndpoint,
                key: None,
                scheme: Some(scheme.into()),
                host: Some(host),
                port: Some(port.get()),
                handle_id: None,
            },
            model::PermissionTargetInput::Handle { handle_id } => Self {
                kind: PermissionTargetKindDto::Handle,
                key: None,
                scheme: None,
                host: None,
                port: None,
                handle_id: Some(handle_id),
            },
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PermissionStateDto {
    Granted,
    Prompt,
    Denied,
}

impl From<model::PermissionStateKind> for PermissionStateDto {
    fn from(v: model::PermissionStateKind) -> Self {
        match v {
            model::PermissionStateKind::Granted => Self::Granted,
            model::PermissionStateKind::Prompt => Self::Prompt,
            model::PermissionStateKind::Denied => Self::Denied,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PermissionPersistenceDto {
    Session,
    Persistent,
}

impl From<model::PermissionPersistenceKind> for PermissionPersistenceDto {
    fn from(v: model::PermissionPersistenceKind) -> Self {
        match v {
            model::PermissionPersistenceKind::Session => Self::Session,
            model::PermissionPersistenceKind::Persistent => Self::Persistent,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PermissionDecisionDto {
    GrantSession,
    GrantPersistent,
    Prompt,
    Deny,
}

impl From<PermissionDecisionDto> for model::PermissionDecisionKind {
    fn from(v: PermissionDecisionDto) -> Self {
        match v {
            PermissionDecisionDto::GrantSession => Self::GrantSession,
            PermissionDecisionDto::GrantPersistent => Self::GrantPersistent,
            PermissionDecisionDto::Prompt => Self::Prompt,
            PermissionDecisionDto::Deny => Self::Deny,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PermissionQueryDto {
    pub state: PermissionStateDto,
    pub persistence: Option<PermissionPersistenceDto>,
    pub handle: Option<PickedHandleDto>,
}

impl From<model::PermissionQueryInfo> for PermissionQueryDto {
    fn from(v: model::PermissionQueryInfo) -> Self {
        Self {
            state: v.state.into(),
            persistence: v.persistence.map(Into::into),
            handle: v.handle.map(Into::into),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PermissionRequestOutcomeDto {
    pub state: PermissionStateDto,
    pub persistence: Option<PermissionPersistenceDto>,
    pub approval_id: Option<String>,
    pub reason: Option<String>,
    pub handle: Option<PickedHandleDto>,
}

impl From<model::PermissionRequestOutcomeInfo> for PermissionRequestOutcomeDto {
    fn from(v: model::PermissionRequestOutcomeInfo) -> Self {
        Self {
            state: v.state.into(),
            persistence: v.persistence.map(Into::into),
            approval_id: v.approval_id,
            reason: v.reason,
            handle: v.handle.map(Into::into),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PermissionProcessUpdateDto {
    pub pid: u64,
    pub mounts: Vec<VfsMountDto>,
    pub capabilities: Vec<String>,
}

impl From<model::PermissionProcessUpdateInfo> for PermissionProcessUpdateDto {
    fn from(v: model::PermissionProcessUpdateInfo) -> Self {
        Self {
            pid: v.pid,
            mounts: v.mounts.into_iter().map(Into::into).collect(),
            capabilities: v.capabilities,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PermissionCommitDto {
    pub state: PermissionStateDto,
    pub persistence: Option<PermissionPersistenceDto>,
    pub handle: Option<PickedHandleDto>,
    pub updates: Vec<PermissionProcessUpdateDto>,
}

impl From<model::PermissionCommitInfo> for PermissionCommitDto {
    fn from(v: model::PermissionCommitInfo) -> Self {
        Self {
            state: v.state.into(),
            persistence: v.persistence.map(Into::into),
            handle: v.handle.map(Into::into),
            updates: v.updates.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubjectGrantItemDto {
    pub target: PermissionTargetDto,
    pub state: PermissionStateDto,
    pub persistence: Option<PermissionPersistenceDto>,
    pub handle: Option<PickedHandleDto>,
}

impl From<model::SubjectGrantItemInfo> for SubjectGrantItemDto {
    fn from(v: model::SubjectGrantItemInfo) -> Self {
        Self {
            target: v.target.into(),
            state: v.state.into(),
            persistence: v.persistence.map(Into::into),
            handle: v.handle.map(Into::into),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SubjectPermissionsDto {
    pub actor_hex: String,
    pub context_domain_hex: String,
    pub package_ref_key: String,
    pub app_id: String,
    pub source_space_hex: Option<String>,
    pub unit_id: String,
    pub app_name: HashMap<String, String>,
    pub icon_data_url: Option<String>,
    pub scope: DomainKindDto,
    pub entries: Vec<SubjectGrantItemDto>,
}

impl From<model::SubjectPermissionsInfo> for SubjectPermissionsDto {
    fn from(v: model::SubjectPermissionsInfo) -> Self {
        Self {
            actor_hex: v.actor_hex,
            context_domain_hex: v.context_domain_hex,
            package_ref_key: v.package_ref_key,
            app_id: v.app_id,
            source_space_hex: v.source_space_hex,
            unit_id: v.unit_id,
            app_name: v.app_name.into_iter().collect(),
            icon_data_url: v.icon_data_url,
            scope: v.scope.into(),
            entries: v.entries.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpacePickerEntryDto {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
}

impl From<model::SpacePickerEntryInfo> for SpacePickerEntryDto {
    fn from(v: model::SpacePickerEntryInfo) -> Self {
        Self {
            name: v.name,
            path: v.path,
            is_dir: v.is_dir,
            size: v.size,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SaveBindingSpecDto {
    pub scope: BindingScopeDto,
    pub match_kind: BindingMatchKindDto,
}

impl From<SaveBindingSpecDto> for model::SaveBindingSpec {
    fn from(v: SaveBindingSpecDto) -> Self {
        Self {
            scope: v.scope.into(),
            match_kind: v.match_kind.into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageTargetDto {
    pub app_id: String,
    pub source_space_hex: Option<String>,
}

impl From<model::PackageTargetInfo> for PackageTargetDto {
    fn from(v: model::PackageTargetInfo) -> Self {
        Self {
            app_id: v.app_id,
            source_space_hex: v.source_space_hex,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ActiveOpenPreferenceDto {
    pub scope: BindingScopeDto,
    pub target: PackageTargetDto,
}

impl From<model::ActiveOpenPreferenceInfo> for ActiveOpenPreferenceDto {
    fn from(v: model::ActiveOpenPreferenceInfo) -> Self {
        Self {
            scope: v.scope.into(),
            target: v.target.into(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenDecisionDto {
    AutoLaunch,
    Choose,
    NoHandler,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OpenResolutionDto {
    pub path: String,
    pub file_name: String,
    pub mime: String,
    pub extension: String,
    pub action: OpenActionDto,
    pub writable: bool,
    pub decision: OpenDecisionDto,
    pub auto_target: Option<PackageTargetDto>,
    pub active_pref: Option<ActiveOpenPreferenceDto>,
    pub candidates: Vec<OpenHandlerCandidateDto>,
}

impl From<model::OpenResolutionInfo> for OpenResolutionDto {
    fn from(v: model::OpenResolutionInfo) -> Self {
        let (decision, auto_target) = match v.decision {
            model::OpenDecisionInfo::AutoLaunch(target) => {
                (OpenDecisionDto::AutoLaunch, Some(target.into()))
            }
            model::OpenDecisionInfo::Choose => (OpenDecisionDto::Choose, None),
            model::OpenDecisionInfo::NoHandler => (OpenDecisionDto::NoHandler, None),
        };
        Self {
            path: v.path,
            file_name: v.file_name,
            mime: v.mime,
            extension: v.extension,
            action: v.action.into(),
            writable: v.writable,
            decision,
            auto_target,
            active_pref: v.active_pref.map(Into::into),
            candidates: v.candidates.into_iter().map(Into::into).collect(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommittedOpenDto {
    pub reused_existing: bool,
    pub launched: Option<LaunchedProcessDto>,
    pub pid: u64,
    pub target: OpenTargetDto,
}

impl From<model::CommittedOpenInfo> for CommittedOpenDto {
    fn from(v: model::CommittedOpenInfo) -> Self {
        let (reused_existing, launched, pid) = match v.outcome {
            model::CommittedOpenOutcome::ReusedExisting { pid } => (true, None, pid),
            model::CommittedOpenOutcome::SpawnedNew(proc_info) => {
                let pid = proc_info.pid;
                (false, Some((*proc_info).into()), pid)
            }
        };
        Self {
            reused_existing,
            launched,
            pid,
            target: v.target.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permission_target_dto_rejects_missing_required_fields_and_zero_port() {
        let missing_key = PermissionTargetDto {
            kind: PermissionTargetKindDto::Capability,
            key: None,
            scheme: None,
            host: None,
            port: None,
            handle_id: None,
        };
        assert!(model::PermissionTargetInput::try_from(missing_key).is_err());

        let missing_scheme = PermissionTargetDto {
            kind: PermissionTargetKindDto::HttpEndpoint,
            key: None,
            scheme: None,
            host: Some("example.com".into()),
            port: Some(443),
            handle_id: None,
        };
        assert!(model::PermissionTargetInput::try_from(missing_scheme).is_err());

        let zero_port = PermissionTargetDto {
            kind: PermissionTargetKindDto::HttpEndpoint,
            key: None,
            scheme: Some(HttpSchemeDto::Https),
            host: Some("example.com".into()),
            port: Some(0),
            handle_id: None,
        };
        assert!(model::PermissionTargetInput::try_from(zero_port).is_err());

        let missing_handle = PermissionTargetDto {
            kind: PermissionTargetKindDto::Handle,
            key: None,
            scheme: None,
            host: None,
            port: None,
            handle_id: Some("   ".into()),
        };
        assert!(model::PermissionTargetInput::try_from(missing_handle).is_err());
    }
}
