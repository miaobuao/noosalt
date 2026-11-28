pub mod dto;

use space_os::runtime_services::{accounts as rs_accounts, bundle, host};

pub use dto::*;

use crate::frb_generated::StreamSink;

fn ensure_bootstrapped() {
    node_bootstrap::ensure_platform_driver_registered();
}

pub async fn inspect_pairing_bundle(
    bundle_hex: String,
) -> Result<BundlePreviewDto, ClientErrorDto> {
    bundle::inspect_pairing_bundle(&bundle_hex)
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn inspect_recovery_assist_bundle(
    bundle_hex: String,
) -> Result<BundlePreviewDto, ClientErrorDto> {
    bundle::inspect_recovery_assist_bundle(&bundle_hex)
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn inspect_recovery_card(
    card_input: Vec<u8>,
) -> Result<RecoveryCardPreviewDto, ClientErrorDto> {
    host::inspect_recovery_card(card_input)
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn discard_prepared_recovery_card(preparation_id: String) {
    host::discard_prepared_recovery_card(preparation_id);
}

pub async fn prepare_encrypted_recovery_card(
    password: String,
    hint: Option<String>,
    display_name: Option<String>,
) -> Result<PreparedEncryptedRecoveryCardDto, ClientErrorDto> {
    host::prepare_encrypted_recovery_card(password, hint, display_name)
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

pub async fn remove_space(node_id: u64, space_hex: String) -> Result<(), ClientErrorDto> {
    host::remove_space(node_id, space_hex)
        .await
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

pub async fn read_sys_asset(path: String) -> Result<Vec<u8>, ClientErrorDto> {
    ensure_bootstrapped();
    host::read_sys_asset(path).await.map_err(Into::into)
}

pub async fn proc_spawn_app(
    node_id: u64,
    desktop_pid: u64,
    app_id: String,
    source_space_hex: Option<String>,
) -> Result<LaunchedProcessDto, ClientErrorDto> {
    host::proc_spawn_app(node_id, desktop_pid, app_id, source_space_hex)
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

pub async fn proc_grant_space_mount(
    node_id: u64,
    pid: u64,
    space_hex: String,
    mount_point: String,
    space_subpath: String,
    writable: bool,
) -> Result<Vec<VfsMountDto>, ClientErrorDto> {
    host::proc_grant_space_mount(
        node_id,
        pid,
        space_hex,
        mount_point,
        space_subpath,
        writable,
    )
    .await
    .map(|items| items.into_iter().map(Into::into).collect())
    .map_err(Into::into)
}

pub async fn proc_revoke_mount(
    node_id: u64,
    pid: u64,
    mount_point: String,
) -> Result<Vec<VfsMountDto>, ClientErrorDto> {
    host::proc_revoke_mount(node_id, pid, mount_point)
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

pub async fn pkg_inspect_source(
    node_id: u64,
    pid: u64,
    source_space_hex: Option<String>,
    source_path: String,
) -> Result<PackageSummaryDto, ClientErrorDto> {
    host::pkg_inspect_source(node_id, pid, source_space_hex, source_path)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
pub async fn pkg_install_from_source(
    node_id: u64,
    pid: u64,
    source_space_hex: Option<String>,
    source_path: String,
    approved_mounts: Vec<AppMountSpecDto>,
    approved_capabilities: Vec<String>,
    availability: PackageAvailabilityDto,
    installed_at_ms: u64,
    expected_source_hash_hex: Option<String>,
) -> Result<PackageInstallOutcomeDto, ClientErrorDto> {
    let mounts = approved_mounts.into_iter().map(Into::into).collect();
    host::pkg_install_from_source(
        node_id,
        pid,
        source_space_hex,
        source_path,
        mounts,
        approved_capabilities,
        availability.into(),
        installed_at_ms,
        expected_source_hash_hex,
    )
    .await
    .map(Into::into)
    .map_err(Into::into)
}

pub async fn pkg_update_if_not_expanded(
    node_id: u64,
    pid: u64,
    source_space_hex: Option<String>,
    source_path: String,
    installed_at_ms: u64,
) -> Result<PackageUpdateOutcomeDto, ClientErrorDto> {
    host::pkg_update_if_not_expanded(node_id, pid, source_space_hex, source_path, installed_at_ms)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn pkg_uninstall(
    node_id: u64,
    pid: u64,
    source_space_hex: Option<String>,
    app_id: String,
) -> Result<PackageUninstallOutcomeDto, ClientErrorDto> {
    host::pkg_uninstall(node_id, pid, source_space_hex, app_id)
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

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
pub async fn sys_commit_open(
    node_id: u64,
    caller_pid: u64,
    desktop_pid: u64,
    path: String,
    action: String,
    target_app_id: String,
    target_source_space_hex: Option<String>,
    save_binding: Option<SaveBindingSpecDto>,
) -> Result<CommittedOpenDto, ClientErrorDto> {
    host::sys_commit_open(
        node_id,
        caller_pid,
        desktop_pid,
        path,
        action,
        target_app_id,
        target_source_space_hex,
        save_binding.map(Into::into),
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
    target_space_hex: Option<String>,
) -> Result<OpenTargetDto, ClientErrorDto> {
    host::sys_commit_save_as(
        node_id,
        caller_pid,
        dir_subpath,
        file_name,
        data,
        target_space_hex,
    )
    .await
    .map(Into::into)
    .map_err(Into::into)
}

pub async fn sys_begin_save_as(
    node_id: u64,
    caller_pid: u64,
    dir_subpath: String,
    file_name: String,
    total_size: Option<u64>,
    target_space_hex: Option<String>,
) -> Result<SaveAsStreamSessionDto, ClientErrorDto> {
    host::sys_begin_save_as(
        node_id,
        caller_pid,
        dir_subpath,
        file_name,
        total_size,
        target_space_hex,
    )
    .await
    .map(Into::into)
    .map_err(Into::into)
}

pub async fn sys_write_save_as_chunk(
    node_id: u64,
    caller_pid: u64,
    session_id: String,
    offset: u64,
    data: Vec<u8>,
) -> Result<VfsWriteChunkAckDto, ClientErrorDto> {
    host::sys_write_save_as_chunk(node_id, caller_pid, session_id, offset, data)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn sys_commit_save_as_stream(
    node_id: u64,
    caller_pid: u64,
    session_id: String,
) -> Result<OpenTargetDto, ClientErrorDto> {
    host::sys_commit_save_as_stream(node_id, caller_pid, session_id)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn sys_abort_save_as(
    node_id: u64,
    caller_pid: u64,
    session_id: String,
) -> Result<(), ClientErrorDto> {
    host::sys_abort_save_as(node_id, caller_pid, session_id)
        .await
        .map_err(Into::into)
}

pub async fn sys_inspect_host_asset_source(
    node_id: u64,
    caller_pid: u64,
    slot: String,
    path: String,
) -> Result<HostAssetSourceInfoDto, ClientErrorDto> {
    host::sys_inspect_host_asset_source(node_id, caller_pid, slot, path)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn sys_commit_host_asset_from_vfs(
    node_id: u64,
    caller_pid: u64,
    slot: String,
    path: String,
    expected_source_pin: String,
) -> Result<HostAssetInfoDto, ClientErrorDto> {
    host::sys_commit_host_asset_from_vfs(node_id, caller_pid, slot, path, expected_source_pin)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn host_set_asset_bytes(
    node_id: u64,
    caller_pid: u64,
    slot: String,
    file_name: String,
    bytes: Vec<u8>,
) -> Result<HostAssetInfoDto, ClientErrorDto> {
    host::host_set_asset_bytes(node_id, caller_pid, slot, file_name, bytes)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn host_clear_asset(
    node_id: u64,
    caller_pid: u64,
    slot: String,
) -> Result<(), ClientErrorDto> {
    host::host_clear_asset(node_id, caller_pid, slot)
        .await
        .map_err(Into::into)
}

pub async fn host_get_asset_meta(
    node_id: u64,
    caller_pid: u64,
    slot: String,
) -> Result<Option<HostAssetInfoDto>, ClientErrorDto> {
    host::host_get_asset_meta(node_id, caller_pid, slot)
        .await
        .map(|opt| opt.map(Into::into))
        .map_err(Into::into)
}

pub async fn host_read_asset_range(
    node_id: u64,
    caller_pid: u64,
    slot: String,
    offset: u64,
    len: u64,
) -> Result<VfsReadChunkDto, ClientErrorDto> {
    host::host_read_asset_range(node_id, caller_pid, slot, offset, len)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn media_sanitize_raster(
    bytes: Vec<u8>,
    bounds: Option<SafeImageBoundsDto>,
) -> Result<SafeRasterImageDto, ClientErrorDto> {
    host::media_sanitize_raster(bytes, bounds.map(Into::into))
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn media_read_safe_image(
    node_id: u64,
    caller_pid: u64,
    path: String,
    bounds: Option<SafeImageBoundsDto>,
) -> Result<SafeRasterImageDto, ClientErrorDto> {
    host::media_read_safe_image(node_id, caller_pid, path, bounds.map(Into::into))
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

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
pub async fn bindings_set(
    node_id: u64,
    pid: u64,
    scope: BindingScopeDto,
    match_kind: BindingMatchKindDto,
    key: String,
    target_package_id: String,
    target_source_space_hex: Option<String>,
    target_unit_id: Option<String>,
) -> Result<(), ClientErrorDto> {
    host::bindings_set(
        node_id,
        pid,
        scope.into(),
        match_kind.into(),
        key,
        target_package_id,
        target_source_space_hex,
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

#[allow(
    clippy::too_many_arguments,
    reason = "explicit API/protocol parameters match bridge or workflow call contract"
)]
pub async fn bindings_set_privileged_contract(
    node_id: u64,
    space_hex: String,
    scope: BindingScopeDto,
    contract: String,
    target_package_id: String,
    target_source_space_hex: Option<String>,
    target_unit_id: Option<String>,
) -> Result<(), ClientErrorDto> {
    host::bindings_set_privileged_contract(
        node_id,
        space_hex,
        scope.into(),
        contract,
        target_package_id,
        target_source_space_hex,
        target_unit_id,
    )
    .await
    .map_err(Into::into)
}

pub async fn bindings_clear_privileged_contract(
    node_id: u64,
    space_hex: String,
    scope: BindingScopeDto,
    contract: String,
) -> Result<(), ClientErrorDto> {
    host::bindings_clear_privileged_contract(node_id, space_hex, scope.into(), contract)
        .await
        .map_err(Into::into)
}

pub async fn vfs_stat(
    node_id: u64,
    pid: u64,
    path: String,
    shell_scoped: Option<bool>,
) -> Result<VfsStatDto, ClientErrorDto> {
    host::vfs_stat_scoped(node_id, pid, path, shell_scoped.unwrap_or(false))
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn vfs_readdir(
    node_id: u64,
    pid: u64,
    path: String,
    shell_scoped: Option<bool>,
) -> Result<Vec<VfsDirEntryDto>, ClientErrorDto> {
    host::vfs_readdir_scoped(node_id, pid, path, shell_scoped.unwrap_or(false))
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn vfs_read(
    node_id: u64,
    pid: u64,
    path: String,
    shell_scoped: Option<bool>,
) -> Result<Vec<u8>, ClientErrorDto> {
    host::vfs_read_scoped(node_id, pid, path, shell_scoped.unwrap_or(false))
        .await
        .map_err(Into::into)
}

pub async fn vfs_write(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
    shell_scoped: Option<bool>,
) -> Result<(), ClientErrorDto> {
    host::vfs_write_scoped(node_id, pid, path, data, shell_scoped.unwrap_or(false))
        .await
        .map_err(Into::into)
}

pub async fn vfs_write_with_policy(
    node_id: u64,
    pid: u64,
    path: String,
    data: Vec<u8>,
    write_policy: VfsWritePolicyDto,
    shell_scoped: Option<bool>,
) -> Result<(), ClientErrorDto> {
    host::vfs_write_with_policy_scoped(
        node_id,
        pid,
        path,
        data,
        write_policy.try_into()?,
        shell_scoped.unwrap_or(false),
    )
    .await
    .map_err(Into::into)
}

pub async fn vfs_mkdir(
    node_id: u64,
    pid: u64,
    path: String,
    write_policy: Option<VfsWritePolicyDto>,
    shell_scoped: Option<bool>,
) -> Result<(), ClientErrorDto> {
    host::vfs_mkdir_scoped(
        node_id,
        pid,
        path,
        write_policy.map(TryInto::try_into).transpose()?,
        shell_scoped.unwrap_or(false),
    )
    .await
    .map_err(Into::into)
}

pub async fn vfs_remove(
    node_id: u64,
    pid: u64,
    path: String,
    shell_scoped: Option<bool>,
) -> Result<(), ClientErrorDto> {
    host::vfs_remove_scoped(node_id, pid, path, shell_scoped.unwrap_or(false))
        .await
        .map_err(Into::into)
}

pub async fn vfs_rename(
    node_id: u64,
    pid: u64,
    from: String,
    to: String,
    shell_scoped: Option<bool>,
) -> Result<(), ClientErrorDto> {
    host::vfs_rename_scoped(node_id, pid, from, to, shell_scoped.unwrap_or(false))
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

pub async fn vfs_begin_write(
    node_id: u64,
    pid: u64,
    path: String,
    expected_version_hex: Option<String>,
    total_size: Option<u64>,
) -> Result<VfsWriteSessionDto, ClientErrorDto> {
    host::vfs_begin_write(node_id, pid, path, expected_version_hex, total_size)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn vfs_write_chunk(
    node_id: u64,
    pid: u64,
    session_id: String,
    offset: u64,
    data: Vec<u8>,
) -> Result<VfsWriteChunkAckDto, ClientErrorDto> {
    host::vfs_write_chunk(node_id, pid, session_id, offset, data)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn vfs_commit_write(
    node_id: u64,
    pid: u64,
    session_id: String,
) -> Result<Option<String>, ClientErrorDto> {
    host::vfs_commit_write(node_id, pid, session_id)
        .await
        .map_err(Into::into)
}

pub async fn vfs_abort_write(
    node_id: u64,
    pid: u64,
    session_id: String,
) -> Result<(), ClientErrorDto> {
    host::vfs_abort_write(node_id, pid, session_id)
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

pub async fn vfs_read_version(
    node_id: u64,
    pid: u64,
    path: String,
    version_hex: String,
) -> Result<Vec<u8>, ClientErrorDto> {
    host::vfs_read_version(node_id, pid, path, version_hex)
        .await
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

pub async fn vfs_create_log(
    node_id: u64,
    pid: u64,
    path: String,
    flags: u8,
) -> Result<(), ClientErrorDto> {
    host::vfs_create_log(node_id, pid, path, flags)
        .await
        .map_err(Into::into)
}

pub async fn vfs_append_log(
    node_id: u64,
    pid: u64,
    path: String,
    body: Vec<u8>,
) -> Result<VfsLogEventDto, ClientErrorDto> {
    host::vfs_append_log(node_id, pid, path, body)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn vfs_mutate_log(
    node_id: u64,
    pid: u64,
    path: String,
    owner_hex: String,
    nonce_hex: String,
    parent_record_hexes: Vec<String>,
    op: VfsLogMutationOpDto,
) -> Result<String, ClientErrorDto> {
    let op_info = op.try_into()?;
    host::vfs_mutate_log(
        node_id,
        pid,
        path,
        owner_hex,
        nonce_hex,
        parent_record_hexes,
        op_info,
    )
    .await
    .map_err(Into::into)
}

pub async fn vfs_read_log(
    node_id: u64,
    pid: u64,
    path: String,
    cursor: Option<String>,
    limit: u32,
    direction: VfsLogReadDirectionDto,
) -> Result<VfsLogReadPageDto, ClientErrorDto> {
    host::vfs_read_log(node_id, pid, path, cursor, limit, direction.into())
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn shell_exec(
    node_id: u64,
    pid: u64,
    cwd: Option<String>,
    command: String,
    read_only: bool,
) -> Result<ShellExecDto, ClientErrorDto> {
    host::shell_exec(node_id, pid, cwd, command, read_only)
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

pub async fn shell_reset(node_id: u64, pid: u64) -> Result<(), ClientErrorDto> {
    host::shell_reset(node_id, pid).await.map_err(Into::into)
}

pub async fn members_list(
    node_id: u64,
    pid: u64,
    space_hex: Option<String>,
) -> Result<Vec<MemberDto>, ClientErrorDto> {
    host::members_list(node_id, pid, space_hex)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn get_self_profile(
    node_id: u64,
    space_hex: Option<String>,
) -> Result<SelfProfileDto, ClientErrorDto> {
    host::get_self_profile(node_id, space_hex)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn get_self_avatar_bytes(
    node_id: u64,
) -> Result<Option<SafeRasterImageDto>, ClientErrorDto> {
    host::get_self_avatar_bytes(node_id)
        .await
        .map(|opt| opt.map(Into::into))
        .map_err(Into::into)
}

pub async fn set_self_profile(
    node_id: u64,
    name_update: ProfileTextUpdateDto,
    avatar_update: ProfileAvatarUpdateDto,
) -> Result<SelfProfileDto, ClientErrorDto> {
    let name_upd = name_update.try_into()?;
    let avatar_upd = avatar_update.try_into()?;
    host::set_self_profile(node_id, name_upd, avatar_upd)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn members_get_self_profile(
    node_id: u64,
    pid: u64,
    space_hex: Option<String>,
) -> Result<SelfProfileDto, ClientErrorDto> {
    host::members_get_self_profile(node_id, pid, space_hex)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn members_set_self_profile(
    node_id: u64,
    pid: u64,
    name_update: ProfileTextUpdateDto,
    avatar_update: ProfileAvatarUpdateDto,
) -> Result<SelfProfileDto, ClientErrorDto> {
    let name_upd = name_update.try_into()?;
    let avatar_upd = avatar_update.try_into()?;
    host::members_set_self_profile(node_id, pid, name_upd, avatar_upd)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn members_set_space_profile(
    node_id: u64,
    pid: u64,
    space_hex: Option<String>,
    name_update: ProfileTextUpdateDto,
    avatar_update: ProfileAvatarUpdateDto,
) -> Result<SelfProfileDto, ClientErrorDto> {
    let name_upd = name_update.try_into()?;
    let avatar_upd = avatar_update.try_into()?;
    host::members_set_space_profile(node_id, pid, space_hex, name_upd, avatar_upd)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn members_set_alias(
    node_id: u64,
    pid: u64,
    target_user_hex: String,
    alias: Option<String>,
) -> Result<Option<String>, ClientErrorDto> {
    host::members_set_alias(node_id, pid, target_user_hex, alias)
        .await
        .map_err(Into::into)
}

pub async fn members_create_invitation(
    node_id: u64,
    pid: u64,
    role: GrantableRoleDto,
    audience: GrantAudienceSpecDto,
    expires_at_unix_secs: Option<u64>,
    space_hex: Option<String>,
) -> Result<InvitationCreatedDto, ClientErrorDto> {
    let validated_audience = audience.try_into()?;
    let validated_expiry = match expires_at_unix_secs {
        Some(raw) => Some(
            std::num::NonZeroU64::new(raw).ok_or_else(|| ClientErrorDto {
                code: ClientErrorCodeDto::InvalidInput,
                message: "expires_at_unix_secs must be greater than 0".to_owned(),
            })?,
        ),
        None => None,
    };
    host::members_create_invitation(
        node_id,
        pid,
        role.into(),
        validated_audience,
        validated_expiry,
        space_hex,
    )
    .await
    .map(Into::into)
    .map_err(Into::into)
}

pub async fn members_list_grants(
    node_id: u64,
    pid: u64,
    space_hex: Option<String>,
) -> Result<Vec<SpaceGrantDto>, ClientErrorDto> {
    host::members_list_grants(node_id, pid, space_hex)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn members_revoke_grant(
    node_id: u64,
    pid: u64,
    grant_id_hex: String,
    space_hex: Option<String>,
) -> Result<ManagementActionResultDto, ClientErrorDto> {
    host::members_revoke_grant(node_id, pid, grant_id_hex, space_hex)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn members_set_role(
    node_id: u64,
    pid: u64,
    user_hex: String,
    role: GrantableRoleDto,
    space_hex: Option<String>,
) -> Result<ManagementActionResultDto, ClientErrorDto> {
    host::members_set_role(node_id, pid, user_hex, role.into(), space_hex)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn members_remove_member(
    node_id: u64,
    pid: u64,
    user_hex: String,
    space_hex: Option<String>,
) -> Result<ManagementActionResultDto, ClientErrorDto> {
    host::members_remove_member(node_id, pid, user_hex, space_hex)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn members_transfer_ownership(
    node_id: u64,
    pid: u64,
    new_owner_hex: String,
    space_hex: Option<String>,
) -> Result<ManagementActionResultDto, ClientErrorDto> {
    host::members_transfer_ownership(node_id, pid, new_owner_hex, space_hex)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn proc_check_security_action(
    node_id: u64,
    pid: u64,
    group: SecurityActionGroupDto,
) -> Result<(), ClientErrorDto> {
    host::proc_check_security_action(node_id, pid, group.into())
        .await
        .map_err(Into::into)
}

pub async fn open_accounts_workspace(
    root_dir: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
) -> Result<dto::AccountsWorkspaceDto, ClientErrorDto> {
    ensure_bootstrapped();
    rs_accounts::open_accounts_workspace(root_dir, key_file, bind_addr, no_relay)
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
    ensure_bootstrapped();
    rs_accounts::create_account_slot(root_dir, key_file, bind_addr, no_relay, label)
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
    ensure_bootstrapped();
    rs_accounts::reopen_account(root_dir, account_id, key_file, bind_addr, no_relay)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn set_active_account(
    root_dir: String,
    account_id: String,
) -> Result<String, ClientErrorDto> {
    ensure_bootstrapped();
    rs_accounts::set_active_account(root_dir, account_id)
        .await
        .map_err(Into::into)
}

pub async fn rename_account(
    root_dir: String,
    account_id: String,
    label: Option<String>,
) -> Result<Option<String>, ClientErrorDto> {
    ensure_bootstrapped();
    rs_accounts::rename_account(root_dir, account_id, label)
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
    ensure_bootstrapped();
    rs_accounts::remove_account(root_dir, account_id, key_file, bind_addr, no_relay)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn close_accounts_workspace(root_dir: String) -> Result<(), ClientErrorDto> {
    ensure_bootstrapped();
    rs_accounts::close_accounts_workspace(root_dir)
        .await
        .map_err(Into::into)
}

pub async fn update_client_preferences(
    root_dir: String,
    preferences: dto::ClientPreferencesDto,
) -> Result<dto::ClientPreferencesDto, ClientErrorDto> {
    ensure_bootstrapped();
    let validated = preferences.try_into().map_err(ClientErrorDto::from)?;
    rs_accounts::update_client_preferences(root_dir, validated)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn srv_connect(
    node_id: u64,
    pid: u64,
    service_id: String,
    version_range: Option<String>,
) -> Result<dto::ServiceConnectionInfoDto, ClientErrorDto> {
    host::srv_connect(node_id, pid, service_id, version_range)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn srv_call(
    node_id: u64,
    pid: u64,
    connection_id: String,
    method: String,
    params_json: String,
    binary_payload: Option<Vec<u8>>,
) -> Result<dto::ServiceCallResponseDto, ClientErrorDto> {
    host::srv_call(
        node_id,
        pid,
        connection_id,
        method,
        params_json,
        binary_payload,
    )
    .await
    .map(Into::into)
    .map_err(Into::into)
}

pub async fn srv_disconnect(
    node_id: u64,
    pid: u64,
    connection_id: String,
) -> Result<(), ClientErrorDto> {
    host::srv_disconnect(node_id, pid, connection_id)
        .await
        .map_err(Into::into)
}

pub async fn proc_check_http_target(
    node_id: u64,
    pid: u64,
    scheme: String,
    host: String,
    port: u16,
) -> Result<dto::HttpHostPolicyDecisionDto, ClientErrorDto> {
    host::proc_check_http_target(node_id, pid, scheme, host, port)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn proc_approve_http_host(
    node_id: u64,
    pid: u64,
    host: String,
    port: u16,
    persist: bool,
) -> Result<dto::ApprovedHttpHostDto, ClientErrorDto> {
    host::proc_approve_http_host(node_id, pid, host, port, persist)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn revoke_approved_http_host(
    node_id: u64,
    context_domain_hex: String,
    package_ref_key: String,
    unit_id: String,
    host: String,
    port: u16,
) -> Result<bool, ClientErrorDto> {
    host::revoke_approved_http_host(
        node_id,
        context_domain_hex,
        package_ref_key,
        unit_id,
        host,
        port,
    )
    .await
    .map_err(Into::into)
}

pub async fn list_approved_http_hosts(
    node_id: u64,
) -> Result<Vec<dto::ApprovedHttpHostDto>, ClientErrorDto> {
    host::list_approved_http_hosts(node_id)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn merge_app_data_conflicts(
    node_id: u64,
    domain_hex: String,
    domain_local_key: String,
) -> Result<u64, ClientErrorDto> {
    host::merge_app_data_conflicts(node_id, domain_hex, domain_local_key)
        .await
        .map_err(Into::into)
}

pub async fn proc_spawn_workbench(
    node_id: u64,
    target: TargetKindDto,
) -> Result<LaunchedProcessDto, ClientErrorDto> {
    host::proc_spawn_workbench(node_id, target.into())
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn proc_session_snapshot_json(
    node_id: u64,
    workbench_pid: u64,
) -> Result<String, ClientErrorDto> {
    host::proc_session_snapshot_json(node_id, workbench_pid)
        .await
        .map_err(Into::into)
}

#[allow(
    clippy::too_many_arguments,
    reason = "FRB bridge endpoint mirrors multi-domain instance launch parameters"
)]
pub async fn proc_spawn_instance_in_domain(
    node_id: u64,
    workbench_pid: u64,
    target_space_hex: Option<String>,
    source_space_hex: Option<String>,
    app_id: String,
    launch_origin: String,
    source_surface: Option<String>,
    focus_grant: Option<String>,
    seat_epoch: Option<u64>,
) -> Result<dto::LaunchedInstanceResultDto, ClientErrorDto> {
    host::proc_spawn_instance_in_domain(
        node_id,
        workbench_pid,
        target_space_hex,
        source_space_hex,
        app_id,
        launch_origin,
        source_surface,
        focus_grant,
        seat_epoch,
    )
    .await
    .map(Into::into)
    .map_err(Into::into)
}

pub async fn proc_close_instance(
    node_id: u64,
    workbench_pid: u64,
    instance_id: String,
) -> Result<Option<String>, ClientErrorDto> {
    host::proc_close_instance(node_id, workbench_pid, instance_id)
        .await
        .map_err(Into::into)
}

pub async fn proc_set_suspendable(
    node_id: u64,
    pid: u64,
    suspendable: bool,
) -> Result<bool, ClientErrorDto> {
    host::proc_set_suspendable(node_id, pid, suspendable)
        .await
        .map_err(Into::into)
}

pub async fn proc_report_surface_crashed(
    node_id: u64,
    pid: u64,
) -> Result<Option<String>, ClientErrorDto> {
    host::proc_report_surface_crashed(node_id, pid)
        .await
        .map_err(Into::into)
}

pub async fn proc_list_spaces_for_pid(
    node_id: u64,
    pid: u64,
) -> Result<Vec<SpaceSummaryDto>, ClientErrorDto> {
    host::proc_list_spaces_for_pid(node_id, pid)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn proc_list_installed_in_domain(
    node_id: u64,
    pid: u64,
    target_space_hex: Option<String>,
) -> Result<Vec<PackageSummaryDto>, ClientErrorDto> {
    host::proc_list_installed_in_domain(node_id, pid, target_space_hex)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn poll_ready<F: std::future::Future>(fut: F) -> F::Output {
        let mut fut = std::pin::pin!(fut);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            std::task::Poll::Ready(out) => out,
            std::task::Poll::Pending => {
                panic!("sync bridge helper unexpectedly returned Pending")
            }
        }
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn bridge_delegates_sync_helpers_on_native_and_wasm() {
        assert!(poll_ready(inspect_pairing_bundle("zz".to_owned())).is_err());
        assert!(poll_ready(inspect_recovery_assist_bundle("".to_owned())).is_err());
        assert!(poll_ready(inspect_recovery_card(Vec::new())).is_err());
        poll_ready(discard_prepared_recovery_card("nonexistent".to_owned()));
    }
}
