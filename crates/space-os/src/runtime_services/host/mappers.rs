use std::collections::BTreeMap;

use peer_fabric::{
    ApproverPairingSnapshot, ApproverPairingStateSnapshot, DeviceRef, DomainSyncPhase,
    EnrolleePairingPhase, GrantableRole, InvitationClaimPhase, Role, UserDeviceStatus,
};
use space_vfs::{
    VfsLogEvent, VfsLogEventContent, VfsNodeKind as CoreVfsNodeKind,
    VfsWritePolicy as CoreVfsWritePolicy,
};

use crate::runtime_services::bindings::{BindingMatchKind, BindingScope};
use crate::runtime_services::grants::{HandleResourceKind, HttpEndpointScheme};
use crate::runtime_services::manifest::{DomainKind, LaunchType, UnitActivation, UnitKind};
use crate::runtime_services::media::SafeRasterImage;
use crate::runtime_services::model::*;
use crate::runtime_services::open::OpenAction;
use crate::runtime_services::package::{
    PackageAvailabilityScope, PackageInstallStatus, PackageSummary,
};
use crate::runtime_services::process::{
    LaunchedProcess, OpenTargetInfo as ProcOpenTargetInfo, ProcessKind, TargetKind,
};

pub(super) fn map_role(role: Role) -> MemberRole {
    match role {
        Role::Owner => MemberRole::Owner,
        Role::Manager => MemberRole::Manager,
        Role::Editor => MemberRole::Editor,
        Role::Viewer => MemberRole::Viewer,
    }
}

pub(super) fn map_grantable_role(role: GrantableRole) -> GrantableRoleKind {
    match role {
        GrantableRole::Manager => GrantableRoleKind::Manager,
        GrantableRole::Editor => GrantableRoleKind::Editor,
        GrantableRole::Viewer => GrantableRoleKind::Viewer,
    }
}

pub(super) fn map_device_status(status: UserDeviceStatus) -> DeviceStatusKind {
    match status {
        UserDeviceStatus::ManagementHost => DeviceStatusKind::ManagementHost,
        UserDeviceStatus::Active => DeviceStatusKind::Active,
        UserDeviceStatus::Retired => DeviceStatusKind::Retired,
    }
}

pub(super) fn map_pairing_candidate(cand: DeviceRef) -> PairingCandidateInfo {
    PairingCandidateInfo {
        user_hex: hex::encode(cand.user.as_bytes()),
        device_hex: hex::encode(cand.device.as_bytes()),
    }
}

pub(super) fn map_approver_pairing(p: ApproverPairingSnapshot) -> ApproverPairingInfo {
    let state = match p.state {
        ApproverPairingStateSnapshot::Offered => ApproverPairingStateInfo::Offered,
        ApproverPairingStateSnapshot::Verified { candidate } => {
            ApproverPairingStateInfo::Verified {
                candidate: map_pairing_candidate(candidate),
            }
        }
        ApproverPairingStateSnapshot::Approved { candidate } => {
            ApproverPairingStateInfo::Approved {
                candidate: map_pairing_candidate(candidate),
            }
        }
        ApproverPairingStateSnapshot::Rejected { candidate } => {
            ApproverPairingStateInfo::Rejected {
                candidate: candidate.map(map_pairing_candidate),
            }
        }
    };
    ApproverPairingInfo {
        ceremony_hex: hex::encode(p.ceremony.as_bytes()),
        state,
    }
}

pub(super) fn map_enrollee_phase(phase: EnrolleePairingPhase) -> EnrolleePairingPhaseKind {
    match phase {
        EnrolleePairingPhase::ApproverVerified => EnrolleePairingPhaseKind::ApproverVerified,
        EnrolleePairingPhase::Enrolled => EnrolleePairingPhaseKind::Enrolled,
        EnrolleePairingPhase::Rejected => EnrolleePairingPhaseKind::Rejected,
    }
}

pub(super) fn map_claimer_phase(phase: InvitationClaimPhase) -> InvitationPhaseKind {
    match phase {
        InvitationClaimPhase::Admitted => InvitationPhaseKind::Admitted,
        InvitationClaimPhase::PendingHost => InvitationPhaseKind::PendingHost,
        InvitationClaimPhase::Rejected => InvitationPhaseKind::Rejected,
    }
}

pub(super) fn map_log_event(ev: VfsLogEvent) -> VfsLogEventInfo {
    let content = match ev.content {
        VfsLogEventContent::Active(body) => VfsLogEventContentInfo::Active(body),
        VfsLogEventContent::Redacted => VfsLogEventContentInfo::Redacted,
    };
    VfsLogEventInfo {
        subkey_owner_hex: ev.subkey_owner_hex,
        subkey_nonce_hex: ev.subkey_nonce_hex,
        subkey_id_hex: ev.subkey_id_hex,
        author_user_hex: ev.author_user_hex,
        storage_epoch: ev.storage_epoch,
        latest_causal_height: ev.latest_causal_height,
        latest_record_hex: ev.latest_record_hex,
        active_record_hexes: ev.active_record_hexes,
        content,
    }
}

pub(super) fn map_sync_phase(phase: DomainSyncPhase) -> DomainSyncPhaseKind {
    match phase {
        DomainSyncPhase::Idle => DomainSyncPhaseKind::Idle,
        DomainSyncPhase::WaitingPeer => DomainSyncPhaseKind::WaitingPeer,
        DomainSyncPhase::WaitingHost => DomainSyncPhaseKind::WaitingHost,
        DomainSyncPhase::Connecting => DomainSyncPhaseKind::Connecting,
        DomainSyncPhase::SyncingMetadata => DomainSyncPhaseKind::SyncingMetadata,
        DomainSyncPhase::SyncingBodies => DomainSyncPhaseKind::SyncingBodies,
    }
}

pub(super) fn map_vfs_kind(kind: CoreVfsNodeKind) -> VfsNodeKind {
    match kind {
        CoreVfsNodeKind::File => VfsNodeKind::File,
        CoreVfsNodeKind::Directory => VfsNodeKind::Directory,
        CoreVfsNodeKind::AppendLog => VfsNodeKind::AppendLog,
    }
}

pub(super) fn map_vfs_write_policy(policy: CoreVfsWritePolicy) -> VfsWritePolicy {
    match policy {
        CoreVfsWritePolicy::ManagersOnly => VfsWritePolicy::ManagersOnly,
        CoreVfsWritePolicy::AuthorOnly => VfsWritePolicy::AuthorOnly,
        CoreVfsWritePolicy::DomainEditors => VfsWritePolicy::DomainEditors,
        CoreVfsWritePolicy::Group(g) => VfsWritePolicy::Group(g),
    }
}

pub(super) fn from_model_write_policy(policy: VfsWritePolicy) -> CoreVfsWritePolicy {
    match policy {
        VfsWritePolicy::ManagersOnly => CoreVfsWritePolicy::ManagersOnly,
        VfsWritePolicy::AuthorOnly => CoreVfsWritePolicy::AuthorOnly,
        VfsWritePolicy::DomainEditors => CoreVfsWritePolicy::DomainEditors,
        VfsWritePolicy::Group(g) => CoreVfsWritePolicy::Group(g),
    }
}

pub(super) fn map_mounts(mounts: Vec<space_vfs::MountInfo>) -> Vec<VfsMountInfo> {
    mounts
        .into_iter()
        .map(|m| VfsMountInfo {
            mount_point: m.mount_point.as_str().to_owned(),
            readonly: !m.writable,
            source: m.label,
        })
        .collect()
}

pub(super) fn map_launch_type(m: LaunchType) -> LaunchTypeKind {
    match m {
        LaunchType::Singleton => LaunchTypeKind::Singleton,
        LaunchType::Specified => LaunchTypeKind::Specified,
        LaunchType::Multiton => LaunchTypeKind::Multiton,
    }
}

pub(super) fn map_domain_kind(k: DomainKind) -> DomainKindInfo {
    match k {
        DomainKind::Space => DomainKindInfo::Space,
        DomainKind::Home => DomainKindInfo::Home,
    }
}

pub(super) fn map_process_kind(k: ProcessKind) -> ProcessKindInfo {
    match k {
        ProcessKind::Gui => ProcessKindInfo::Gui,
        ProcessKind::Service => ProcessKindInfo::Service,
    }
}

pub(super) fn map_install_status(s: PackageInstallStatus) -> PackageInstallStatusKind {
    match s {
        PackageInstallStatus::NotInstalled => PackageInstallStatusKind::NotInstalled,
        PackageInstallStatus::Installed => PackageInstallStatusKind::Installed,
        PackageInstallStatus::UpdateAvailable => PackageInstallStatusKind::UpdateAvailable,
    }
}

pub(super) fn map_target_kind(t: TargetKindInfo) -> TargetKind {
    match t {
        TargetKindInfo::SessionGraphical => TargetKind::SessionGraphical,
        TargetKindInfo::SessionRescue => TargetKind::SessionRescue,
    }
}

pub(super) fn map_unit_kind(k: UnitKind) -> UnitKindInfo {
    match k {
        UnitKind::Surface => UnitKindInfo::Surface,
        UnitKind::Service => UnitKindInfo::Service,
        UnitKind::Oneshot => UnitKindInfo::Oneshot,
    }
}

pub(super) fn map_unit_activation(a: UnitActivation) -> UnitActivationInfo {
    match a {
        UnitActivation::Manual => UnitActivationInfo::Manual,
        UnitActivation::OnDemand => UnitActivationInfo::OnDemand,
    }
}

pub(super) fn map_binding_scope(s: BindingScope) -> BindingScopeKind {
    match s {
        BindingScope::Global => BindingScopeKind::Global,
        BindingScope::Space => BindingScopeKind::Space,
    }
}

pub(super) fn unmap_binding_scope(s: BindingScopeKind) -> BindingScope {
    match s {
        BindingScopeKind::Global => BindingScope::Global,
        BindingScopeKind::Space => BindingScope::Space,
    }
}

pub(super) fn unmap_binding_match_kind(k: BindingMatchKindInfo) -> BindingMatchKind {
    match k {
        BindingMatchKindInfo::Contract => BindingMatchKind::Contract,
        BindingMatchKindInfo::Extension => BindingMatchKind::Extension,
        BindingMatchKindInfo::MimeExact => BindingMatchKind::MimeExact,
        BindingMatchKindInfo::MimeFamily => BindingMatchKind::MimeFamily,
    }
}

pub(super) fn map_package_availability(a: PackageAvailabilityScope) -> PackageAvailabilityKind {
    match a {
        PackageAvailabilityScope::Global => PackageAvailabilityKind::Global,
        PackageAvailabilityScope::SpaceScoped => PackageAvailabilityKind::SpaceScoped,
    }
}

pub(super) fn map_package_summary(p: PackageSummary) -> PackageSummaryInfo {
    let mut mount_reasons = BTreeMap::new();
    let requested_mounts = p
        .requested_mounts
        .into_iter()
        .map(|m| {
            if let Some(reason) = m.reason {
                mount_reasons.insert(m.mount_point.clone(), reason);
            }
            AppMountSpec {
                mount_point: m.mount_point,
                space_subpath: m.space_subpath,
                writable: m.writable,
            }
        })
        .collect();
    PackageSummaryInfo {
        app_id: p.app_id,
        source_space_hex: p.source_space_hex,
        name: p.name,
        version: p.version,
        entry: p.entry,
        icon_data_url: p.icon_data_url,
        scope: map_domain_kind(p.scope),
        description: p.description,
        ui_kit: p.ui_kit,
        launch_type: map_launch_type(p.launch_type),
        availability: map_package_availability(p.availability),
        source_path: p.source_path,
        install_status: map_install_status(p.install_status),
        installed_hash_hex: p.installed_hash_hex,
        source_hash_hex: p.source_hash_hex,
        permission_set_hash_hex: p.permission_set_hash_hex,
        http_hosts: p.http_hosts,
        requested_mounts,
        approved_mounts: p
            .approved_mounts
            .into_iter()
            .map(|m| AppMountSpec {
                mount_point: m.mount_point,
                space_subpath: m.space_subpath,
                writable: m.writable,
            })
            .collect(),
        mount_reasons,
        requested_capabilities: p.requested_capabilities,
        approved_capabilities: p.approved_capabilities,
        capability_reasons: p.capability_reasons,
        file_handlers: p
            .file_handlers
            .into_iter()
            .map(|h| FileHandlerInfo {
                id: h.id,
                actions: h.actions,
                mime_types: h.mime_types,
                extensions: h.extensions,
            })
            .collect(),
        services: p
            .services
            .into_iter()
            .map(|s| ServiceSpecInfo {
                id: s.id,
                entry: s.entry,
                triggers: s.triggers,
            })
            .collect(),
        provides: p.provides,
        units: p
            .units
            .into_iter()
            .map(|u| UnitSummaryInfo {
                id: u.id,
                kind: map_unit_kind(u.kind),
                activation: map_unit_activation(u.activation),
                launch_type: map_launch_type(u.launch_type),
                exported: u.exported,
                provides: u.provides,
            })
            .collect(),
    }
}

pub(super) fn map_open_action(action: OpenAction) -> OpenActionKind {
    match action {
        OpenAction::View => OpenActionKind::View,
        OpenAction::Edit => OpenActionKind::Edit,
    }
}

pub(super) fn unmap_open_action(action: OpenActionKind) -> OpenAction {
    match action {
        OpenActionKind::View => OpenAction::View,
        OpenActionKind::Edit => OpenAction::Edit,
    }
}

pub(super) fn unmap_handle_resource_kind(kind: HandleResourceKindInfo) -> HandleResourceKind {
    match kind {
        HandleResourceKindInfo::File => HandleResourceKind::File,
        HandleResourceKindInfo::Directory => HandleResourceKind::Directory,
    }
}

pub(super) fn unmap_http_scheme(scheme: HttpSchemeKind) -> HttpEndpointScheme {
    match scheme {
        HttpSchemeKind::Http => HttpEndpointScheme::Http,
        HttpSchemeKind::Https => HttpEndpointScheme::Https,
    }
}

pub(super) fn unmap_launch_origin(
    origin: LaunchOriginKind,
) -> crate::runtime_services::instances::LaunchOrigin {
    match origin {
        LaunchOriginKind::Sidebar => crate::runtime_services::instances::LaunchOrigin::Sidebar,
        LaunchOriginKind::DerivedIntent => {
            crate::runtime_services::instances::LaunchOrigin::DerivedIntent
        }
        LaunchOriginKind::Launcher => crate::runtime_services::instances::LaunchOrigin::Launcher,
        LaunchOriginKind::Companion => crate::runtime_services::instances::LaunchOrigin::Companion,
        LaunchOriginKind::SystemRestore => {
            crate::runtime_services::instances::LaunchOrigin::SystemRestore
        }
    }
}

pub(super) fn map_open_target(t: ProcOpenTargetInfo) -> OpenTargetInfo {
    OpenTargetInfo {
        handle_id: t.handle_id,
        path: t.path,
        display_path: t.display_path,
        name: t.name,
        mime: t.mime,
        action: map_open_action(t.action),
        writable: t.writable,
    }
}

pub(super) fn map_launched_process(l: LaunchedProcess) -> LaunchedProcessInfo {
    LaunchedProcessInfo {
        pid: l.pid,
        ppid: l.ppid,
        kind: map_process_kind(l.kind),
        app_id: l.app_id,
        source_space_hex: l.source_space_hex,
        name: l.name,
        icon_data_url: l.icon_data_url,
        scope: map_domain_kind(l.scope),
        ui_kit: l.ui_kit,
        launch_type: map_launch_type(l.launch_type),
        tree_hash_hex: l.tree_hash_hex,
        entry_path: l.entry_path,
        entry_html: l.entry_html,
        app_files: l
            .app_files
            .into_iter()
            .map(|f| AppBundleFileInfo {
                path: f.path,
                mime: f.mime,
                bytes: f.bytes,
            })
            .collect(),
        mounts: map_mounts(l.mounts),
        capabilities: l.capabilities,
        http_hosts: l.http_hosts,
    }
}

pub(super) fn map_safe_raster(img: SafeRasterImage) -> SafeRasterImageInfo {
    SafeRasterImageInfo {
        bytes: img.bytes,
        mime: img.mime.as_str().to_owned(),
        digest: img.digest.to_canonical_string(),
        width: img.width,
        height: img.height,
        size_bytes: img.size_bytes,
        frames: img.frames,
        animated: img.animated,
        creator_user_hex: img.creator_user_hex,
    }
}
