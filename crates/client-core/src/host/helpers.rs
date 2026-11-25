use std::net::SocketAddr;

use crdt_doc::CrdtDoc;
use peer_runtime::{DomainSyncPhase, OsEntropy, ProductEvent, RuntimeHandle, SequencedEvent};
use peer_workflows::{
    ApproverPairingPhase, ClaimerInvitationPhase, EnrolleePairingPhase, HostLockState,
};
use protocol_crypto::EntropySource;
use protocol_types::{AccessDomainId, ResourceId, ResourceRef};
use replica_kernel::authority::Role;
use space_apps::{
    BindingMatchKind, BindingScope, LaunchMode, PackageAvailabilityScope, PackageInstallStatus,
    ProcessKind, TargetKind, UnitActivation, UnitKind,
};
use space_vfs::{VfsError, VfsNodeKind as CoreVfsNodeKind, VfsWritePolicy as CoreVfsWritePolicy};

use super::state::{HostObjects, HostRepo};
use crate::error::{ClientError, ClientErrorCode};
use crate::model::*;

pub(super) async fn collect_endpoint_addrs(
    handle: &RuntimeHandle<HostRepo, HostObjects>,
    wait_relay: bool,
) -> Vec<String> {
    if wait_relay && handle.endpoint_addr().addrs.is_empty() {
        tokio::select! {
            () = handle.endpoint().online() => {}
            () = n0_future::time::sleep(std::time::Duration::from_secs(3)) => {}
        }
    }
    let ep_addr = handle.endpoint_addr();
    let mut out: Vec<String> = ep_addr.ip_addrs().map(ToString::to_string).collect();
    out.extend(ep_addr.relay_urls().map(ToString::to_string));
    out
}

pub(super) fn parse_transport_addrs(
    raw: &[String],
) -> Result<Vec<iroh::TransportAddr>, ClientError> {
    raw.iter()
        .map(|s| {
            if let Ok(sock) = s.parse::<SocketAddr>() {
                Ok(iroh::TransportAddr::Ip(sock))
            } else if let Ok(relay) = s.parse::<iroh::RelayUrl>() {
                Ok(iroh::TransportAddr::Relay(relay))
            } else {
                Err(ClientError::invalid_input(format!("invalid addr '{s}'")))
            }
        })
        .collect()
}

pub(super) fn rand_32() -> Result<[u8; 32], ClientError> {
    let mut entropy =
        OsEntropy::open().map_err(|e| ClientError::internal(format!("open entropy: {e}")))?;
    let mut out = [0_u8; 32];
    entropy
        .fill_256_bits(&mut out)
        .map_err(|_| ClientError::internal("OS entropy unavailable"))?;
    Ok(out)
}

pub(super) fn parse_hex_32(raw: &str, label: &str) -> Result<[u8; 32], ClientError> {
    let bytes = hex::decode(raw.trim())
        .map_err(|_| ClientError::invalid_input(format!("invalid {label} hex")))?;
    bytes
        .try_into()
        .map_err(|_| ClientError::invalid_input(format!("{label} must be 32 bytes (64 hex chars)")))
}

pub(super) fn parse_resource_ref(
    domain_hex: &str,
    resource_hex: &str,
) -> Result<ResourceRef, ClientError> {
    Ok(ResourceRef {
        domain: AccessDomainId::from_bytes(parse_hex_32(domain_hex, "domain")?),
        resource: ResourceId::from_bytes(parse_hex_32(resource_hex, "resource")?),
    })
}

pub(super) fn map_role(role: Role) -> MemberRole {
    match role {
        Role::Owner => MemberRole::Owner,
        Role::Manager { .. } => MemberRole::Manager,
        Role::Editor => MemberRole::Editor,
        Role::Viewer => MemberRole::Viewer,
    }
}

pub(super) fn role_into_kernel(role: MemberRole) -> Role {
    match role {
        MemberRole::Owner => Role::Owner,
        MemberRole::Manager => Role::Manager {
            editors: true,
            viewers: true,
        },
        MemberRole::Editor => Role::Editor,
        MemberRole::Viewer => Role::Viewer,
    }
}

pub(super) fn map_lock_state(state: HostLockState) -> LockState {
    match state {
        HostLockState::Locked => LockState::Locked,
        HostLockState::LockedPendingCleanup => LockState::Locking,
        HostLockState::Unlocked => LockState::Unlocked,
    }
}

pub(super) fn map_approver_phase(phase: ApproverPairingPhase) -> ApproverPairingPhaseKind {
    match phase {
        ApproverPairingPhase::Offered => ApproverPairingPhaseKind::Offered,
        ApproverPairingPhase::Challenged => ApproverPairingPhaseKind::Challenged,
        ApproverPairingPhase::Verified => ApproverPairingPhaseKind::Verified,
        ApproverPairingPhase::Approved => ApproverPairingPhaseKind::Approved,
        ApproverPairingPhase::Rejected => ApproverPairingPhaseKind::Rejected,
    }
}

pub(super) fn map_enrollee_phase(phase: EnrolleePairingPhase) -> EnrolleePairingPhaseKind {
    match phase {
        EnrolleePairingPhase::Initialized => EnrolleePairingPhaseKind::Initialized,
        EnrolleePairingPhase::ApproverVerified => EnrolleePairingPhaseKind::ApproverVerified,
        EnrolleePairingPhase::Enrolled => EnrolleePairingPhaseKind::Enrolled,
        EnrolleePairingPhase::Rejected => EnrolleePairingPhaseKind::Rejected,
    }
}

pub(super) fn map_claimer_phase(phase: ClaimerInvitationPhase) -> InvitationPhaseKind {
    match phase {
        ClaimerInvitationPhase::Imported => InvitationPhaseKind::Imported,
        ClaimerInvitationPhase::Admitted => InvitationPhaseKind::Admitted,
        ClaimerInvitationPhase::PendingManagementHost => InvitationPhaseKind::PendingHost,
        ClaimerInvitationPhase::Rejected => InvitationPhaseKind::Rejected,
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

pub(super) fn format_transport_addrs(addrs: &[iroh::TransportAddr]) -> Vec<String> {
    addrs
        .iter()
        .filter_map(|addr| match addr {
            iroh::TransportAddr::Ip(sock) => Some(sock.to_string()),
            iroh::TransportAddr::Relay(relay) => Some(relay.to_string()),
            #[allow(
                unreachable_patterns,
                reason = "iroh::TransportAddr is non_exhaustive across transport updates"
            )]
            _ => None,
        })
        .collect()
}

pub(super) fn lock_state_str(state: HostLockState) -> &'static str {
    match state {
        HostLockState::Locked => "locked",
        HostLockState::LockedPendingCleanup => "locking",
        HostLockState::Unlocked => "unlocked",
    }
}

pub(super) fn now_epoch_ms() -> u64 {
    crate::accounts::now_epoch_ms()
}

pub(super) fn map_event(entry: &SequencedEvent) -> WatchEvent {
    let (kind, domain_hex, space_hex, resource_hex, detail) = match &entry.event {
        ProductEvent::HostChanged {
            lock_state,
            subject,
        } => (
            WatchEventKind::HostChanged,
            None,
            None,
            None,
            format!(
                "{}:{}",
                lock_state_str(*lock_state),
                subject
                    .map(|s| hex::encode(s.user.as_bytes()))
                    .unwrap_or_default()
            ),
        ),
        ProductEvent::OperationUpdated {
            operation,
            domain,
            space,
            resource,
        } => (
            WatchEventKind::OperationUpdated,
            domain.map(|d| hex::encode(d.as_bytes())),
            space.map(|s| hex::encode(s.as_bytes())),
            resource.map(|r| hex::encode(r.resource.as_bytes())),
            hex::encode(operation.as_bytes()),
        ),
        ProductEvent::DomainConverged {
            domain,
            deferred_seals,
        } => (
            WatchEventKind::DomainConverged,
            Some(hex::encode(domain.as_bytes())),
            None,
            None,
            format!("deferred={}", deferred_seals.len()),
        ),
        ProductEvent::DomainSyncProgress { domain } => (
            WatchEventKind::DomainSyncProgress,
            Some(hex::encode(domain.as_bytes())),
            None,
            None,
            String::new(),
        ),
        ProductEvent::SpaceChanged { space, domain } => (
            WatchEventKind::SpaceChanged,
            Some(hex::encode(domain.as_bytes())),
            Some(hex::encode(space.as_bytes())),
            None,
            hex::encode(space.as_bytes()),
        ),
        ProductEvent::ResourceUpdated { target, version } => (
            WatchEventKind::ResourceUpdated,
            Some(hex::encode(target.domain.as_bytes())),
            None,
            Some(hex::encode(target.resource.as_bytes())),
            version
                .map(|v| hex::encode(v.object_id().as_bytes()))
                .unwrap_or_default(),
        ),
        ProductEvent::OutboxUpdated { operation, phase } => (
            WatchEventKind::OutboxUpdated,
            None,
            None,
            None,
            format!("{} {phase:?}", hex::encode(operation.as_bytes())),
        ),
        ProductEvent::PairingUpdated { ceremony } => (
            WatchEventKind::PairingUpdated,
            None,
            None,
            None,
            hex::encode(ceremony.as_bytes()),
        ),
        ProductEvent::InvitationUpdated {
            invitation,
            domain,
            space,
        } => (
            WatchEventKind::InvitationUpdated,
            Some(hex::encode(domain.as_bytes())),
            space.map(|s| hex::encode(s.as_bytes())),
            None,
            hex::encode(invitation.as_bytes()),
        ),
        ProductEvent::PeerSynced {
            endpoint,
            changed: _,
        } => (
            WatchEventKind::PeerSynced,
            None,
            None,
            None,
            hex::encode(endpoint.as_bytes()),
        ),
        ProductEvent::RealtimeDeltaReceived {
            target,
            author,
            update,
        } => (
            WatchEventKind::RealtimeDelta,
            Some(hex::encode(target.domain.as_bytes())),
            None,
            Some(hex::encode(target.resource.as_bytes())),
            format!(
                "realtime-delta:{}:{}",
                hex::encode(author.device.as_bytes()),
                hex::encode(update)
            ),
        ),
        ProductEvent::RealtimePresenceReceived {
            target,
            author,
            cursor,
            selection_end,
            status,
        } => (
            WatchEventKind::RealtimePresence,
            Some(hex::encode(target.domain.as_bytes())),
            None,
            Some(hex::encode(target.resource.as_bytes())),
            format!(
                "realtime-presence:{}:{cursor}:{selection_end}:{status}",
                hex::encode(author.device.as_bytes()),
            ),
        ),
        ProductEvent::MemberChannelMessageReceived {
            parent_domain,
            app_id: ev_app_id,
            channel: ev_channel,
            ..
        } => (
            WatchEventKind::MemberChannelMessage,
            Some(hex::encode(parent_domain.as_bytes())),
            None,
            None,
            format!("{ev_app_id}:{ev_channel}"),
        ),
        ProductEvent::LocalRetired { subject } => (
            WatchEventKind::LocalRetired,
            None,
            None,
            None,
            hex::encode(subject.device.as_bytes()),
        ),
    };
    WatchEvent {
        cursor: entry.cursor.0,
        kind,
        domain_hex,
        space_hex,
        resource_hex,
        detail,
    }
}

pub(super) fn map_vfs_error(op: &str, err: VfsError) -> ClientError {
    let msg = format!("{op}: {err}");
    match err {
        VfsError::NotFound => ClientError::not_found(msg),
        VfsError::MissingObject => ClientError::new(ClientErrorCode::MissingObject, msg),
        VfsError::PermissionDenied => ClientError::new(ClientErrorCode::PermissionDenied, msg),
        VfsError::ReadOnly => ClientError::new(ClientErrorCode::ReadOnly, msg),
        VfsError::SessionInvalidated => ClientError::new(ClientErrorCode::SessionInvalidated, msg),
        VfsError::AlreadyExists => ClientError::new(ClientErrorCode::AlreadyExists, msg),
        VfsError::Conflict => ClientError::new(ClientErrorCode::Conflict, msg),
        VfsError::Cancelled => ClientError::new(ClientErrorCode::Cancelled, msg),
        VfsError::Unsupported => ClientError::new(ClientErrorCode::Unsupported, msg),
        VfsError::NotADirectory => ClientError::new(ClientErrorCode::NotADirectory, msg),
        VfsError::IsADirectory => ClientError::new(ClientErrorCode::IsADirectory, msg),
        VfsError::InvalidPath | VfsError::InvalidInput(_) => ClientError::invalid_input(msg),
        VfsError::Backend(_) => ClientError::internal(msg),
    }
}

pub(super) fn map_vfs_kind(kind: CoreVfsNodeKind) -> VfsNodeKind {
    match kind {
        CoreVfsNodeKind::File => VfsNodeKind::File,
        CoreVfsNodeKind::Directory => VfsNodeKind::Directory,
        CoreVfsNodeKind::CrdtDoc => VfsNodeKind::CrdtDoc,
    }
}

pub(super) fn map_vfs_write_policy(policy: CoreVfsWritePolicy) -> VfsWritePolicy {
    match policy {
        CoreVfsWritePolicy::ManagersOnly => VfsWritePolicy::ManagersOnly,
        CoreVfsWritePolicy::AuthorOnly => VfsWritePolicy::AuthorOnly,
        CoreVfsWritePolicy::DomainEditors => VfsWritePolicy::DomainEditors,
        CoreVfsWritePolicy::Group(group) => VfsWritePolicy::Group(group),
    }
}

pub(super) fn from_model_write_policy(policy: VfsWritePolicy) -> CoreVfsWritePolicy {
    match policy {
        VfsWritePolicy::ManagersOnly => CoreVfsWritePolicy::ManagersOnly,
        VfsWritePolicy::AuthorOnly => CoreVfsWritePolicy::AuthorOnly,
        VfsWritePolicy::DomainEditors => CoreVfsWritePolicy::DomainEditors,
        VfsWritePolicy::Group(group) => CoreVfsWritePolicy::Group(group),
    }
}

pub(super) fn map_launch_mode(m: LaunchMode) -> LaunchModeKind {
    match m {
        LaunchMode::SingleInstance => LaunchModeKind::SingleInstance,
        LaunchMode::MultiInstance => LaunchModeKind::MultiInstance,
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
        PackageInstallStatus::BuiltIn => PackageInstallStatusKind::BuiltIn,
        PackageInstallStatus::NotInstalled => PackageInstallStatusKind::NotInstalled,
        PackageInstallStatus::Installed => PackageInstallStatusKind::Installed,
        PackageInstallStatus::UpdateAvailable => PackageInstallStatusKind::UpdateAvailable,
    }
}

pub(super) fn map_target_kind(t: TargetKindInfo) -> TargetKind {
    match t {
        TargetKindInfo::SpaceGraphical => TargetKind::SpaceGraphical,
        TargetKindInfo::SpaceRescue => TargetKind::SpaceRescue,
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
        UnitActivation::Eager => UnitActivationInfo::Eager,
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

pub(super) fn map_binding_match_kind(k: BindingMatchKind) -> BindingMatchKindInfo {
    match k {
        BindingMatchKind::Contract => BindingMatchKindInfo::Contract,
        BindingMatchKind::Extension => BindingMatchKindInfo::Extension,
        BindingMatchKind::MimeExact => BindingMatchKindInfo::MimeExact,
        BindingMatchKind::MimeFamily => BindingMatchKindInfo::MimeFamily,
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

pub(super) fn unmap_package_availability(a: PackageAvailabilityKind) -> PackageAvailabilityScope {
    match a {
        PackageAvailabilityKind::Global => PackageAvailabilityScope::Global,
        PackageAvailabilityKind::SpaceScoped => PackageAvailabilityScope::SpaceScoped,
    }
}

pub(super) fn map_package_summary(p: space_apps::PackageSummary) -> PackageSummaryInfo {
    PackageSummaryInfo {
        app_id: p.app_id,
        source_space_hex: p.source_space_hex,
        name: p.name,
        version: p.version,
        entry: p.entry,
        icon_data_url: p.icon_data_url,
        accent: p.accent,
        description: p.description,
        ui_kit: p.ui_kit,
        launch_mode: map_launch_mode(p.launch_mode),
        built_in: p.built_in,
        availability: map_package_availability(p.availability),
        source_path: p.source_path,
        install_status: map_install_status(p.install_status),
        installed_hash_hex: p.installed_hash_hex,
        source_hash_hex: p.source_hash_hex,
        requested_mounts: p
            .requested_mounts
            .into_iter()
            .map(|m| AppMountSpec {
                mount_point: m.mount_point,
                space_subpath: m.space_subpath,
                writable: m.writable,
            })
            .collect(),
        approved_mounts: p
            .approved_mounts
            .into_iter()
            .map(|m| AppMountSpec {
                mount_point: m.mount_point,
                space_subpath: m.space_subpath,
                writable: m.writable,
            })
            .collect(),
        requested_capabilities: p.requested_capabilities,
        approved_capabilities: p.approved_capabilities,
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
                launch_mode: map_launch_mode(u.launch_mode),
                provides: u.provides,
            })
            .collect(),
    }
}

pub(super) fn map_open_target(t: space_apps::OpenTargetInfo) -> OpenTargetInfo {
    OpenTargetInfo {
        handle_id: t.handle_id,
        path: t.path,
        display_path: t.display_path,
        name: t.name,
        mime: t.mime,
        action: t.action,
        writable: t.writable,
    }
}

pub(super) fn map_launched_process(l: space_apps::LaunchedProcess) -> LaunchedProcessInfo {
    LaunchedProcessInfo {
        pid: l.pid,
        ppid: l.ppid,
        kind: map_process_kind(l.kind),
        app_id: l.app_id,
        source_space_hex: l.source_space_hex,
        name: l.name,
        icon_data_url: l.icon_data_url,
        accent: l.accent,
        ui_kit: l.ui_kit,
        launch_mode: map_launch_mode(l.launch_mode),
        built_in: l.built_in,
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

pub(super) fn doc_state_info(
    doc: &CrdtDoc,
    tips: Vec<protocol_types::FileVersionId>,
) -> Result<CrdtDocStateInfo, ClientError> {
    let map_json = serde_json::to_string(&doc.map_json())
        .map_err(|e| ClientError::internal(format!("serialize crdt map: {e}")))?;
    let list_json = serde_json::to_string(&doc.list_json())
        .map_err(|e| ClientError::internal(format!("serialize crdt list: {e}")))?;
    let frontiers = doc.frontier_strings();
    let tips = tips
        .into_iter()
        .map(|v| hex::encode(v.fact_id().object_id().as_bytes()))
        .collect();
    Ok(CrdtDocStateInfo {
        text: doc.text(),
        map_json,
        list_json,
        frontiers,
        tips,
        op_count: doc.op_count() as u64,
    })
}
