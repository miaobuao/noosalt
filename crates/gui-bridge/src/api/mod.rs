pub mod dto;

use client_core::host;
use flutter_rust_bridge::frb;

pub use dto::*;

use crate::frb_generated::StreamSink;

#[frb(sync)]
pub fn validate_space_path(raw: String) -> Result<ParsedSpacePathDto, ClientErrorDto> {
    let parsed = client_core::parse_space_path(&raw)?;
    Ok(ParsedSpacePathDto {
        space_selector: parsed.space_selector,
        segments: parsed.segments,
    })
}

#[frb(sync)]
pub fn inspect_pairing_bundle(bundle_hex: String) -> Result<BundlePreviewDto, ClientErrorDto> {
    client_core::inspect_pairing_bundle(&bundle_hex)
        .map(Into::into)
        .map_err(Into::into)
}

#[frb(sync)]
pub fn inspect_invitation_bundle(bundle_hex: String) -> Result<BundlePreviewDto, ClientErrorDto> {
    client_core::inspect_invitation_bundle(&bundle_hex)
        .map(Into::into)
        .map_err(Into::into)
}

#[frb(sync)]
pub fn inspect_recovery_assist_bundle(
    bundle_hex: String,
) -> Result<BundlePreviewDto, ClientErrorDto> {
    client_core::inspect_recovery_assist_bundle(&bundle_hex)
        .map(Into::into)
        .map_err(Into::into)
}

#[frb(sync)]
pub fn inspect_recovery_card(
    card_input: Vec<u8>,
) -> Result<RecoveryCardPreviewDto, ClientErrorDto> {
    host::inspect_recovery_card(card_input)
        .map(Into::into)
        .map_err(Into::into)
}

#[frb(sync)]
pub fn discard_prepared_recovery_card(preparation_id: String) {
    host::discard_prepared_recovery_card(preparation_id);
}

pub async fn prepare_encrypted_recovery_card(
    password: String,
    hint: Option<String>,
) -> Result<PreparedEncryptedRecoveryCardDto, ClientErrorDto> {
    host::prepare_encrypted_recovery_card(password, hint)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn export_recovery_card_file(
    target_path: String,
    disallowed_data_dir: String,
    card_bytes: Vec<u8>,
) -> Result<(), ClientErrorDto> {
    host::export_recovery_card_file(target_path, disallowed_data_dir, card_bytes)
        .map_err(Into::into)
}

pub async fn initialize_node_identity_from_prepared(
    node_id: u64,
    preparation_id: String,
) -> Result<NodeInitDto, ClientErrorDto> {
    host::initialize_node_identity_from_prepared(node_id, preparation_id)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn recover_node_identity(
    node_id: u64,
    card_input: Vec<u8>,
    password: String,
    assist_bundle_hex: String,
) -> Result<NodeInitDto, ClientErrorDto> {
    host::recover_node_identity(node_id, card_input, password, assist_bundle_hex)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn create_recovery_assist_bundle(node_id: u64) -> Result<String, ClientErrorDto> {
    host::create_recovery_assist_bundle(node_id)
        .await
        .map_err(Into::into)
}

pub async fn list_devices(node_id: u64) -> Result<Vec<DeviceInfoDto>, ClientErrorDto> {
    host::list_devices(node_id)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn request_management_handover(
    node_id: u64,
) -> Result<ManagementActionResultDto, ClientErrorDto> {
    host::request_management_handover(node_id)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn retire_device(
    node_id: u64,
    device_hex: String,
) -> Result<ManagementActionResultDto, ClientErrorDto> {
    host::retire_device(node_id, device_hex)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn open_node(
    data_dir: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
) -> Result<u64, ClientErrorDto> {
    host::open_node(data_dir, key_file, bind_addr, no_relay)
        .await
        .map_err(Into::into)
}

pub async fn close_node(node_id: u64) -> Result<(), ClientErrorDto> {
    host::close_node(node_id).await.map_err(Into::into)
}

pub async fn node_status(node_id: u64) -> Result<NodeStatusDto, ClientErrorDto> {
    host::node_status(node_id)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn list_spaces(node_id: u64) -> Result<Vec<SpaceSummaryDto>, ClientErrorDto> {
    host::list_spaces(node_id)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn create_space(node_id: u64, name: String) -> Result<SpaceSummaryDto, ClientErrorDto> {
    host::create_space(node_id, name)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn set_space_icon(
    node_id: u64,
    space_hex: String,
    file_name: String,
    bytes: Vec<u8>,
) -> Result<SpaceSummaryDto, ClientErrorDto> {
    host::set_space_icon(node_id, space_hex, file_name, bytes)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn clear_space_icon(
    node_id: u64,
    space_hex: String,
) -> Result<SpaceSummaryDto, ClientErrorDto> {
    host::clear_space_icon(node_id, space_hex)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn domain_members(
    node_id: u64,
    domain_hex: String,
) -> Result<Vec<MemberDto>, ClientErrorDto> {
    host::domain_members(node_id, domain_hex)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn list_directory_by_ref(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
) -> Result<Vec<DirectoryEntryDto>, ClientErrorDto> {
    host::list_directory_by_ref(node_id, domain_hex, resource_hex)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn create_directory_in(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
    name: String,
) -> Result<DirectoryEntryDto, ClientErrorDto> {
    host::create_directory_in(node_id, domain_hex, resource_hex, name)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn rename_entry_in(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
    entry_hex: String,
    new_name: String,
) -> Result<(), ClientErrorDto> {
    host::rename_entry_in(node_id, domain_hex, resource_hex, entry_hex, new_name)
        .await
        .map_err(Into::into)
}

pub async fn remove_entry_in(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
    entry_hex: String,
) -> Result<(), ClientErrorDto> {
    host::remove_entry_in(node_id, domain_hex, resource_hex, entry_hex)
        .await
        .map_err(Into::into)
}

pub async fn write_file_in(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
    name: String,
    data: Vec<u8>,
) -> Result<FileSavedDto, ClientErrorDto> {
    host::write_file_in(node_id, domain_hex, resource_hex, name, data)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn save_file_bytes(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
    data: Vec<u8>,
) -> Result<FileSavedDto, ClientErrorDto> {
    host::save_file_bytes(node_id, domain_hex, resource_hex, data)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn read_file_bytes(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
) -> Result<FileContentDto, ClientErrorDto> {
    host::read_file_bytes(node_id, domain_hex, resource_hex)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn file_history(
    node_id: u64,
    domain_hex: String,
    resource_hex: String,
) -> Result<Vec<FileVersionDto>, ClientErrorDto> {
    host::file_history(node_id, domain_hex, resource_hex)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn create_pairing_offer(node_id: u64) -> Result<PairingOfferDto, ClientErrorDto> {
    host::create_pairing_offer(node_id)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn enrollee_pairing_status(
    node_id: u64,
) -> Result<Option<EnrolleePairingDto>, ClientErrorDto> {
    host::enrollee_pairing_status(node_id)
        .await
        .map(|opt| opt.map(Into::into))
        .map_err(Into::into)
}

pub async fn reset_enrollee_pairing(node_id: u64) -> Result<(), ClientErrorDto> {
    host::reset_enrollee_pairing(node_id)
        .await
        .map_err(Into::into)
}

pub async fn join_pairing(
    node_id: u64,
    bundle_hex: String,
) -> Result<EnrolleePairingDto, ClientErrorDto> {
    host::join_pairing(node_id, bundle_hex)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn list_pairings(node_id: u64) -> Result<Vec<ApproverPairingDto>, ClientErrorDto> {
    host::list_pairings(node_id)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn approve_pairing(
    node_id: u64,
    ceremony_hex: String,
) -> Result<ApproverPairingDto, ClientErrorDto> {
    host::approve_pairing(node_id, ceremony_hex)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn reject_pairing(
    node_id: u64,
    ceremony_hex: String,
) -> Result<ApproverPairingDto, ClientErrorDto> {
    host::reject_pairing(node_id, ceremony_hex)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn dismiss_pairing(node_id: u64, ceremony_hex: String) -> Result<(), ClientErrorDto> {
    host::dismiss_pairing(node_id, ceremony_hex)
        .await
        .map_err(Into::into)
}

pub async fn create_space_invitation(
    node_id: u64,
    space_hex: String,
    role: MemberRoleDto,
    expected_user_hex: Option<String>,
    max_uses: Option<u32>,
    expires_at_unix_secs: Option<u64>,
) -> Result<InvitationCreatedDto, ClientErrorDto> {
    host::create_space_invitation(
        node_id,
        space_hex,
        role.into(),
        expected_user_hex,
        max_uses,
        expires_at_unix_secs,
    )
    .await
    .map(Into::into)
    .map_err(Into::into)
}

pub async fn claim_invitation(
    node_id: u64,
    bundle_hex: String,
) -> Result<InvitationClaimedDto, ClientErrorDto> {
    host::claim_invitation(node_id, bundle_hex)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn list_pending_invitations(
    node_id: u64,
) -> Result<Vec<PendingInvitationDto>, ClientErrorDto> {
    host::list_pending_invitations(node_id)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn cancel_pending_invitation(
    node_id: u64,
    invitation_hex: String,
) -> Result<(), ClientErrorDto> {
    host::cancel_pending_invitation(node_id, invitation_hex)
        .await
        .map_err(Into::into)
}

pub async fn list_domain_sync_progress(
    node_id: u64,
) -> Result<Vec<DomainSyncProgressDto>, ClientErrorDto> {
    host::list_domain_sync_progress(node_id)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn list_space_grants(
    node_id: u64,
    space_hex: String,
) -> Result<Vec<SpaceGrantDto>, ClientErrorDto> {
    host::list_space_grants(node_id, space_hex)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn revoke_space_grant(
    node_id: u64,
    space_hex: String,
    grant_id_hex: String,
) -> Result<ManagementActionResultDto, ClientErrorDto> {
    host::revoke_space_grant(node_id, space_hex, grant_id_hex)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn trigger_sync(node_id: u64) -> Result<(), ClientErrorDto> {
    host::trigger_sync(node_id).await.map_err(Into::into)
}

pub async fn latest_cursor(node_id: u64) -> Result<u64, ClientErrorDto> {
    host::latest_cursor(node_id).await.map_err(Into::into)
}

pub async fn watch_events(
    node_id: u64,
    cursor: u64,
    sink: StreamSink<WatchBatchDto>,
) -> Result<(), ClientErrorDto> {
    host::subscribe_events(node_id, cursor, move |batch| sink.add(batch.into()).is_ok())
        .map_err(Into::into)
}

pub async fn lock_node(node_id: u64) -> Result<LockStateDto, ClientErrorDto> {
    host::lock_node(node_id)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn read_sys_asset(path: String) -> Result<Vec<u8>, ClientErrorDto> {
    host::read_sys_asset(path).await.map_err(Into::into)
}

pub async fn proc_spawn_desktop(
    node_id: u64,
    space_hex: String,
    target: TargetKindDto,
) -> Result<LaunchedProcessDto, ClientErrorDto> {
    host::proc_spawn_desktop(node_id, space_hex, target.into())
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn proc_spawn_app(
    node_id: u64,
    desktop_pid: u64,
    app_id: String,
) -> Result<LaunchedProcessDto, ClientErrorDto> {
    host::proc_spawn_app(node_id, desktop_pid, app_id)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn proc_list(node_id: u64, pid: u64) -> Result<Vec<ProcessSummaryDto>, ClientErrorDto> {
    host::proc_list(node_id, pid)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn proc_kill(node_id: u64, pid: u64) -> Result<Vec<u64>, ClientErrorDto> {
    host::proc_kill(node_id, pid).await.map_err(Into::into)
}

pub async fn proc_grant_mount(
    node_id: u64,
    pid: u64,
    mount_point: String,
    space_subpath: String,
    writable: bool,
) -> Result<Vec<VfsMountDto>, ClientErrorDto> {
    host::proc_grant_mount(node_id, pid, mount_point, space_subpath, writable)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn pkg_list_installed(
    node_id: u64,
    pid: u64,
) -> Result<Vec<PackageSummaryDto>, ClientErrorDto> {
    host::pkg_list_installed(node_id, pid)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn pkg_list_catalog(
    node_id: u64,
    pid: u64,
) -> Result<Vec<PackageSummaryDto>, ClientErrorDto> {
    host::pkg_list_catalog(node_id, pid)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn pkg_inspect_catalog(
    node_id: u64,
    pid: u64,
    app_id: String,
) -> Result<PackageSummaryDto, ClientErrorDto> {
    host::pkg_inspect_catalog(node_id, pid, app_id)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

#[allow(clippy::too_many_arguments)]
pub async fn pkg_install_or_update(
    node_id: u64,
    pid: u64,
    app_id: String,
    approved_mounts: Vec<AppMountSpecDto>,
    approved_capabilities: Vec<String>,
    installed_at_ms: u64,
) -> Result<PackageInstallOutcomeDto, ClientErrorDto> {
    let mounts = approved_mounts.into_iter().map(Into::into).collect();
    host::pkg_install_or_update(
        node_id,
        pid,
        app_id,
        mounts,
        approved_capabilities,
        installed_at_ms,
    )
    .await
    .map(Into::into)
    .map_err(Into::into)
}

pub async fn pkg_uninstall(
    node_id: u64,
    pid: u64,
    app_id: String,
) -> Result<PackageUninstallOutcomeDto, ClientErrorDto> {
    host::pkg_uninstall(node_id, pid, app_id)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn sys_resolve_open(
    node_id: u64,
    caller_pid: u64,
    path: String,
    action: String,
    force_chooser: bool,
) -> Result<OpenResolutionDto, ClientErrorDto> {
    host::sys_resolve_open(node_id, caller_pid, path, action, force_chooser)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

#[allow(clippy::too_many_arguments)]
pub async fn sys_commit_open(
    node_id: u64,
    caller_pid: u64,
    desktop_pid: u64,
    path: String,
    action: String,
    target_app_id: String,
    save_binding_scope: Option<BindingScopeDto>,
    save_binding_match_kind: Option<BindingMatchKindDto>,
) -> Result<CommittedOpenDto, ClientErrorDto> {
    host::sys_commit_open(
        node_id,
        caller_pid,
        desktop_pid,
        path,
        action,
        target_app_id,
        save_binding_scope.map(Into::into),
        save_binding_match_kind.map(Into::into),
    )
    .await
    .map(Into::into)
    .map_err(Into::into)
}

pub async fn sys_commit_save_as(
    node_id: u64,
    caller_pid: u64,
    dir_subpath: String,
    file_name: String,
    data: Vec<u8>,
) -> Result<OpenTargetDto, ClientErrorDto> {
    host::sys_commit_save_as(node_id, caller_pid, dir_subpath, file_name, data)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn bindings_list(node_id: u64, pid: u64) -> Result<Vec<BindingEntryDto>, ClientErrorDto> {
    host::bindings_list(node_id, pid)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

#[allow(clippy::too_many_arguments)]
pub async fn bindings_set(
    node_id: u64,
    pid: u64,
    scope: BindingScopeDto,
    match_kind: BindingMatchKindDto,
    key: String,
    target_package_id: String,
    target_unit_id: Option<String>,
) -> Result<(), ClientErrorDto> {
    host::bindings_set(
        node_id,
        pid,
        scope.into(),
        match_kind.into(),
        key,
        target_package_id,
        target_unit_id,
    )
    .await
    .map_err(Into::into)
}

pub async fn bindings_clear(
    node_id: u64,
    pid: u64,
    scope: BindingScopeDto,
    match_kind: BindingMatchKindDto,
    key: String,
) -> Result<(), ClientErrorDto> {
    host::bindings_clear(node_id, pid, scope.into(), match_kind.into(), key)
        .await
        .map_err(Into::into)
}

pub async fn vfs_stat(node_id: u64, pid: u64, path: String) -> Result<VfsStatDto, ClientErrorDto> {
    host::vfs_stat(node_id, pid, path)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn vfs_readdir(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<Vec<VfsDirEntryDto>, ClientErrorDto> {
    host::vfs_readdir(node_id, pid, path)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn vfs_read(node_id: u64, pid: u64, path: String) -> Result<Vec<u8>, ClientErrorDto> {
    host::vfs_read(node_id, pid, path).await.map_err(Into::into)
}

pub async fn vfs_write(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
) -> Result<(), ClientErrorDto> {
    host::vfs_write(node_id, pid, path, data)
        .await
        .map_err(Into::into)
}

pub async fn vfs_mkdir(node_id: u64, pid: u64, path: String) -> Result<(), ClientErrorDto> {
    host::vfs_mkdir(node_id, pid, path)
        .await
        .map_err(Into::into)
}

pub async fn vfs_remove(node_id: u64, pid: u64, path: String) -> Result<(), ClientErrorDto> {
    host::vfs_remove(node_id, pid, path)
        .await
        .map_err(Into::into)
}

pub async fn vfs_rename(
    node_id: u64,
    pid: u64,
    from: String,
    to: String,
) -> Result<(), ClientErrorDto> {
    host::vfs_rename(node_id, pid, from, to)
        .await
        .map_err(Into::into)
}

pub async fn vfs_open(
    node_id: u64,
    pid: u64,
    path: String,
    writable: bool,
) -> Result<u64, ClientErrorDto> {
    host::vfs_open(node_id, pid, path, writable)
        .await
        .map_err(Into::into)
}

pub async fn vfs_read_range(
    node_id: u64,
    pid: u64,
    handle_id: u64,
    offset: u64,
    len: u64,
) -> Result<VfsReadChunkDto, ClientErrorDto> {
    host::vfs_read_range(node_id, pid, handle_id, offset, len)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn vfs_write_cas(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
    expected_version_hex: Option<String>,
) -> Result<Option<String>, ClientErrorDto> {
    host::vfs_write_cas(node_id, pid, path, data, expected_version_hex)
        .await
        .map_err(Into::into)
}

pub async fn vfs_close(node_id: u64, pid: u64, handle_id: u64) -> Result<(), ClientErrorDto> {
    host::vfs_close(node_id, pid, handle_id)
        .await
        .map_err(Into::into)
}

pub async fn vfs_read_tips(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<Vec<VfsFileTipDto>, ClientErrorDto> {
    host::vfs_read_tips(node_id, pid, path)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn vfs_merge_write(
    node_id: u64,
    pid: u64,
    path: String,
    parent_version_hexes: Vec<String>,
    data: Vec<u8>,
) -> Result<Option<String>, ClientErrorDto> {
    host::vfs_merge_write(node_id, pid, path, parent_version_hexes, data)
        .await
        .map_err(Into::into)
}

pub async fn vfs_list_mounts(node_id: u64, pid: u64) -> Result<Vec<VfsMountDto>, ClientErrorDto> {
    host::vfs_list_mounts(node_id, pid)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn vfs_file_history(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<Vec<FileVersionDto>, ClientErrorDto> {
    host::vfs_file_history(node_id, pid, path)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn crdt_open(
    node_id: u64,
    pid: u64,
    path: String,
) -> Result<CrdtDocStateDto, ClientErrorDto> {
    host::crdt_open(node_id, pid, path)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn crdt_apply_edit(
    node_id: u64,
    pid: u64,
    path: String,
    edit_json: String,
) -> Result<CrdtDocStateDto, ClientErrorDto> {
    host::crdt_apply_edit(node_id, pid, path, edit_json)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn crdt_export_shallow_snapshot(
    node_id: u64,
    pid: u64,
    path: String,
    dest_path: String,
) -> Result<CrdtShallowExportDto, ClientErrorDto> {
    host::crdt_export_shallow_snapshot(node_id, pid, path, dest_path)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn crdt_export_clean_snapshot(
    node_id: u64,
    pid: u64,
    path: String,
    dest_path: String,
) -> Result<CrdtShallowExportDto, ClientErrorDto> {
    host::crdt_export_clean_snapshot(node_id, pid, path, dest_path)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn shell_exec(
    node_id: u64,
    pid: u64,
    cwd: Option<String>,
    command: String,
) -> Result<ShellExecDto, ClientErrorDto> {
    host::shell_exec(node_id, pid, cwd, command)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn shell_pty_open(
    node_id: u64,
    pid: u64,
    initial_cwd: Option<String>,
    rows: u16,
    cols: u16,
) -> Result<ShellPtyOpenDto, ClientErrorDto> {
    host::shell_pty_open(node_id, pid, initial_cwd, rows, cols)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn shell_pty_write(
    node_id: u64,
    pid: u64,
    pty_id: u64,
    input: Vec<u8>,
) -> Result<ShellPtyPollDto, ClientErrorDto> {
    host::shell_pty_write(node_id, pid, pty_id, input)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn shell_pty_resize(
    node_id: u64,
    pid: u64,
    pty_id: u64,
    rows: u16,
    cols: u16,
) -> Result<(), ClientErrorDto> {
    host::shell_pty_resize(node_id, pid, pty_id, rows, cols)
        .await
        .map_err(Into::into)
}

pub async fn shell_pty_transcript(
    node_id: u64,
    pid: u64,
    pty_id: u64,
) -> Result<Vec<ShellCommandRecordDto>, ClientErrorDto> {
    host::shell_pty_transcript(node_id, pid, pty_id)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn shell_pty_close(node_id: u64, pid: u64, pty_id: u64) -> Result<(), ClientErrorDto> {
    host::shell_pty_close(node_id, pid, pty_id)
        .await
        .map_err(Into::into)
}

pub async fn members_list(node_id: u64, pid: u64) -> Result<Vec<MemberDto>, ClientErrorDto> {
    host::members_list(node_id, pid)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn members_create_invitation(
    node_id: u64,
    pid: u64,
    role: MemberRoleDto,
    expected_user_hex: Option<String>,
    max_uses: Option<u32>,
    expires_at_unix_secs: Option<u64>,
) -> Result<InvitationCreatedDto, ClientErrorDto> {
    host::members_create_invitation(
        node_id,
        pid,
        role.into(),
        expected_user_hex,
        max_uses,
        expires_at_unix_secs,
    )
    .await
    .map(Into::into)
    .map_err(Into::into)
}

pub async fn members_list_grants(
    node_id: u64,
    pid: u64,
) -> Result<Vec<SpaceGrantDto>, ClientErrorDto> {
    host::members_list_grants(node_id, pid)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn members_revoke_grant(
    node_id: u64,
    pid: u64,
    grant_id_hex: String,
) -> Result<ManagementActionResultDto, ClientErrorDto> {
    host::members_revoke_grant(node_id, pid, grant_id_hex)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn open_accounts_workspace(
    root_dir: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
) -> Result<dto::AccountsWorkspaceDto, ClientErrorDto> {
    client_core::accounts::open_accounts_workspace(root_dir, key_file, bind_addr, no_relay)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn create_account_slot(
    root_dir: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
    label: Option<String>,
) -> Result<dto::AccountSessionDto, ClientErrorDto> {
    client_core::accounts::create_account_slot(root_dir, key_file, bind_addr, no_relay, label)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn reopen_account(
    root_dir: String,
    account_id: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
) -> Result<dto::AccountSessionDto, ClientErrorDto> {
    client_core::accounts::reopen_account(root_dir, account_id, key_file, bind_addr, no_relay)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn set_active_account(
    root_dir: String,
    account_id: String,
) -> Result<String, ClientErrorDto> {
    client_core::accounts::set_active_account(root_dir, account_id)
        .await
        .map_err(Into::into)
}

pub async fn rename_account(
    root_dir: String,
    account_id: String,
    label: Option<String>,
) -> Result<Option<String>, ClientErrorDto> {
    client_core::accounts::rename_account(root_dir, account_id, label)
        .await
        .map_err(Into::into)
}

pub async fn remove_account(
    root_dir: String,
    account_id: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
) -> Result<dto::AccountsWorkspaceDto, ClientErrorDto> {
    client_core::accounts::remove_account(root_dir, account_id, key_file, bind_addr, no_relay)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn close_accounts_workspace(root_dir: String) -> Result<(), ClientErrorDto> {
    client_core::accounts::close_accounts_workspace(root_dir)
        .await
        .map_err(Into::into)
}

pub async fn update_client_preferences(
    root_dir: String,
    preferences: dto::ClientPreferencesDto,
) -> Result<dto::ClientPreferencesDto, ClientErrorDto> {
    client_core::accounts::update_client_preferences(root_dir, preferences.into())
        .await
        .map(Into::into)
        .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn bridge_delegates_sync_helpers_on_native_and_wasm() {
        let parsed = validate_space_path("Studio:/notes/plan.md".to_owned()).unwrap();
        assert_eq!(parsed.space_selector.as_deref(), Some("Studio"));
        assert_eq!(parsed.segments, vec!["notes", "plan.md"]);
        assert!(validate_space_path("/../secret".to_owned()).is_err());
        assert!(inspect_pairing_bundle("zz".to_owned()).is_err());
        assert!(inspect_invitation_bundle("".to_owned()).is_err());
    }
}
