mod apps;
mod conversations;
mod event_bus;
mod files;
mod helpers;
mod lifecycle;
mod member_channel;
mod realtime;
mod recovery;
mod service_bus;
mod shell;
mod spaces;
mod state;
mod streaming;

pub use apps::{
    bindings_clear, bindings_list, bindings_set, pkg_inspect_catalog, pkg_install_or_update,
    pkg_list_catalog, pkg_list_installed, pkg_uninstall, proc_grant_mount, proc_grant_space_mount,
    proc_kill, proc_list, proc_revoke_mount, proc_spawn_app, proc_spawn_desktop,
    proc_spawn_standalone_app, read_sys_asset, sync_personal_state, sys_abort_save_as,
    sys_begin_save_as, sys_commit_open, sys_commit_save_as, sys_commit_save_as_stream,
    sys_resolve_open, sys_write_save_as_chunk,
};
pub use files::{
    crdt_apply_edit, crdt_export_clean_snapshot, crdt_export_shallow_snapshot, crdt_open,
    create_directory, create_directory_in, file_history, list_directory, list_directory_by_ref,
    put_file_bytes, read_file_bytes, remove_entry, remove_entry_in, rename_entry, rename_entry_in,
    save_file_bytes, vfs_abort_write, vfs_begin_write, vfs_close, vfs_commit_write,
    vfs_file_history, vfs_list_mounts, vfs_merge_write, vfs_mkdir, vfs_mkdir_scoped, vfs_open,
    vfs_read, vfs_read_range, vfs_read_scoped, vfs_read_tips, vfs_read_version, vfs_readdir,
    vfs_readdir_scoped, vfs_remove, vfs_remove_scoped, vfs_rename, vfs_rename_scoped, vfs_stat,
    vfs_stat_scoped, vfs_write, vfs_write_cas, vfs_write_chunk, vfs_write_scoped,
    vfs_write_with_policy, vfs_write_with_policy_scoped, write_file_in,
};
pub(crate) use lifecycle::open_node_with_binding;
pub use lifecycle::{
    close_node, init_node, latest_cursor, list_domain_sync_progress, lock_node, node_status,
    open_node, subscribe_events, trigger_sync,
};
pub use recovery::{
    approve_pairing, create_pairing_offer, create_recovery_assist_bundle,
    discard_prepared_recovery_card, dismiss_pairing, enrollee_pairing_status,
    export_recovery_card_file, initialize_node_identity, initialize_node_identity_from_prepared,
    inspect_recovery_card, join_pairing, list_devices, list_pairings,
    prepare_encrypted_recovery_card, prepare_recovery_card, recover_node_identity, reject_pairing,
    request_management_handover, reset_enrollee_pairing, retire_device,
};
pub use service_bus::{srv_call, srv_connect, srv_disconnect};
pub use shell::{
    shell_exec, shell_pty_close, shell_pty_open, shell_pty_resize, shell_pty_transcript,
    shell_pty_write, shell_reset,
};
pub use spaces::{
    cancel_pending_invitation, claim_invitation, clear_space_icon, create_space,
    create_space_invitation, domain_members, list_pending_invitations, list_space_grants,
    list_spaces, members_create_invitation, members_list, members_list_grants,
    members_revoke_grant, revoke_space_grant, set_space_icon,
};
pub(crate) use state::{
    find_open_node_for_binding, get_node_binding, get_node_handle, mark_recorded_subject,
    open_nodes_for_binding, open_nodes_for_root, other_bound_handles, run_on_runtime,
};
#[cfg(target_arch = "wasm32")]
pub(crate) use state::{finish_namespace, map_namespace_open_error};

#[cfg(all(test, target_arch = "wasm32"))]
use std::sync::{Arc, Mutex};

#[cfg(all(test, target_arch = "wasm32"))]
use crate::error::{ClientError, ClientErrorCode};
#[cfg(all(test, target_arch = "wasm32"))]
use crate::keyhost::{
    KeyHostInitializationState, flush_client_key_host, inspect_client_key_host_for_initialization,
    save_subject_hint,
};
#[cfg(all(test, target_arch = "wasm32"))]
use crate::model::LockState;
#[cfg(all(test, target_arch = "wasm32"))]
use identity_root::EncryptedRecoveryCard;
#[cfg(all(test, target_arch = "wasm32"))]
use local_repository::wasm::{NamespaceLease, NamespaceOpenError};
#[cfg(all(test, target_arch = "wasm32"))]
use local_repository::{WebInstallationRepository, WebObjectRepository};
#[cfg(all(test, target_arch = "wasm32"))]
use peer_runtime::{OsEntropy, RuntimeError};
#[cfg(all(test, target_arch = "wasm32"))]
use peer_workflows::{Host, KeyHostInteraction, RecoveryMaterialHost, RecoverySetupRequest};
#[cfg(all(test, target_arch = "wasm32"))]
use platform_keyhost::HandoverRecoveryMaterialHost;
#[cfg(all(test, target_arch = "wasm32"))]
use protocol_types::{AccessDomainId, EndpointId};
#[cfg(all(test, target_arch = "wasm32"))]
use replica_kernel::repository::InstallationRepository;
#[cfg(all(test, target_arch = "wasm32"))]
use state::{
    NodeDirectory, coordinate_web_startup, flush_if_web, flush_if_web_for_handle, get_node,
};
#[cfg(all(test, target_arch = "wasm32"))]
use zeroize::Zeroizing;

#[cfg(all(test, target_arch = "wasm32"))]
mod web_tests;
