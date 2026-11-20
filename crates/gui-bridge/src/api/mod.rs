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
pub fn prepare_recovery_card() -> Result<PreparedRecoveryCardDto, ClientErrorDto> {
    host::prepare_recovery_card()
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

pub async fn init_node(
    data_dir: String,
    key_file: Option<String>,
    recovery_out: Option<String>,
    confirmed_recovery_card: Option<Vec<u8>>,
) -> Result<NodeInitDto, ClientErrorDto> {
    host::init_node(data_dir, key_file, recovery_out, confirmed_recovery_card)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

pub async fn initialize_node_identity(
    node_id: u64,
    confirmed_recovery_card: Vec<u8>,
) -> Result<NodeInitDto, ClientErrorDto> {
    host::initialize_node_identity(node_id, confirmed_recovery_card)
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
) -> Result<InvitationCreatedDto, ClientErrorDto> {
    host::create_space_invitation(node_id, space_hex, role.into(), expected_user_hex)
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
    force_builtin: bool,
) -> Result<LaunchedProcessDto, ClientErrorDto> {
    host::proc_spawn_desktop(node_id, space_hex, force_builtin)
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

pub async fn proc_list(
    node_id: u64,
    space_hex: String,
) -> Result<Vec<ProcessSummaryDto>, ClientErrorDto> {
    host::proc_list(node_id, space_hex)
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
    space_hex: String,
) -> Result<Vec<PackageSummaryDto>, ClientErrorDto> {
    host::pkg_list_installed(node_id, space_hex)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn pkg_list_catalog(
    node_id: u64,
    space_hex: String,
) -> Result<Vec<PackageSummaryDto>, ClientErrorDto> {
    host::pkg_list_catalog(node_id, space_hex)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn pkg_inspect_catalog(
    node_id: u64,
    space_hex: String,
    app_id: String,
) -> Result<PackageSummaryDto, ClientErrorDto> {
    host::pkg_inspect_catalog(node_id, space_hex, app_id)
        .await
        .map(Into::into)
        .map_err(Into::into)
}

#[allow(clippy::too_many_arguments)]
pub async fn pkg_install_or_update(
    node_id: u64,
    space_hex: String,
    app_id: String,
    approved_mounts: Vec<AppMountSpecDto>,
    approved_capabilities: Vec<String>,
    installed_at_ms: u64,
) -> Result<PackageInstallOutcomeDto, ClientErrorDto> {
    let mounts = approved_mounts.into_iter().map(Into::into).collect();
    host::pkg_install_or_update(
        node_id,
        space_hex,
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
    space_hex: String,
    app_id: String,
) -> Result<PackageUninstallOutcomeDto, ClientErrorDto> {
    host::pkg_uninstall(node_id, space_hex, app_id)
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
    save_pref_scope: Option<OpenPrefScopeDto>,
    save_pref_match_kind: Option<OpenPrefMatchKindDto>,
) -> Result<CommittedOpenDto, ClientErrorDto> {
    host::sys_commit_open(
        node_id,
        caller_pid,
        desktop_pid,
        path,
        action,
        target_app_id,
        save_pref_scope.map(Into::into),
        save_pref_match_kind.map(Into::into),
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

pub async fn prefs_list_open_with(
    node_id: u64,
    space_hex: String,
) -> Result<Vec<OpenPrefEntryDto>, ClientErrorDto> {
    host::prefs_list_open_with(node_id, space_hex)
        .await
        .map(|items| items.into_iter().map(Into::into).collect())
        .map_err(Into::into)
}

pub async fn prefs_clear_open_with(
    node_id: u64,
    space_hex: String,
    scope: OpenPrefScopeDto,
    match_kind: OpenPrefMatchKindDto,
    key: String,
) -> Result<(), ClientErrorDto> {
    host::prefs_clear_open_with(node_id, space_hex, scope.into(), match_kind.into(), key)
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
