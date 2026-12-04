//! Unified JSON + binary command dispatcher over `space-os` host services.
//!
//! Commands are statically classified into two distinct typed domains:
//! - [`HostAdminOp`]: trusted host administration (accounts, node lifecycle, recovery, pairing,
//!   host-confirmed approval commits, host pickers, and host-only administrative actions).
//! - [`ProcessSyscall`]: process-scoped syscalls carrying a mandatory `pid` / `callerPid`
//!   enforced by the kernel capability model (`fs_*`, `srv_*`, `permissions_*`, `portal_*`,
//!   `sys_*`, `proc_*`, `shell_*`, and caller-authorized storage commands).
//!
//! Shared directly by the native desktop host shell, Web WASM host bridge, and remote CLI host.

use std::collections::BTreeMap;
use std::num::NonZeroU16;

use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::accounts;
use super::bundle;
use super::error::{ClientError, ClientErrorCode};
use super::host;
use super::model::{
    BindingScopeKind, ClientLocale, ClientThemeMode, ClientUiScaleMode, FsLogMutationOpInfo,
    FsLogReadDirectionKind, FsWritePolicy, HandleResourceKindInfo, HostSpaceFsTarget,
    HttpSchemeKind, LaunchOriginKind, NetworkPreferencesPatch, OpenActionKind,
    PermissionDecisionKind, PermissionTargetInput, PushAgentModeKind, PushDeviceTargetInput,
    SaveBindingSpec, ServiceFrameInput, ServiceHandleAttachmentInput, ServiceTargetInput,
    SpaceBindingInfo, TargetKindInfo, UiScalePct,
};

#[derive(Debug)]
pub struct HostDispatchResponse {
    pub result: Value,
    pub binary: Option<Vec<u8>>,
}

impl HostDispatchResponse {
    fn json(value: impl serde::Serialize) -> Result<Self, ClientError> {
        let result = serde_json::to_value(value)
            .map_err(|e| ClientError::internal(format!("serialize host response: {e}")))?;
        Ok(Self {
            result,
            binary: None,
        })
    }

    fn json_with_binary(
        value: impl serde::Serialize,
        binary: Option<Vec<u8>>,
    ) -> Result<Self, ClientError> {
        let result = serde_json::to_value(value)
            .map_err(|e| ClientError::internal(format!("serialize host response: {e}")))?;
        Ok(Self { result, binary })
    }

    fn empty() -> Self {
        Self {
            result: Value::Null,
            binary: None,
        }
    }
}

/// Explicit remote-transport access policy for a classified [`HostCommand`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RemoteCommandPolicy {
    /// Allowed over authenticated remote host transport without host-path rewriting.
    Allowed,
    /// Allowed over authenticated remote host transport only after overriding `rootDir`,
    /// `keyFile`, `bindAddr`, and `noRelay` from operator server configuration.
    PinWorkspaceAndNodeConfig,
    /// Allowed over authenticated remote host transport only after overriding `rootDir`
    /// from operator server configuration.
    PinWorkspaceRoot,
    /// Structurally blocked over remote host transport (local OS filesystem paths or
    /// host-local node lifecycle).
    Denied,
}

/// Trusted host administration commands (accounts, node lifecycle, recovery, pairing,
/// host approval commits, host pickers, and trusted host teardown/maintenance).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostAdminOp {
    OpenAccountsWorkspace,
    CreateAccountSlot,
    ReopenAccount,
    SetActiveAccount,
    RenameAccount,
    RemoveAccount,
    UpdateClientPreferences,
    CloseAccountsWorkspace,
    OpenNode,
    CloseNode,
    NodeStatus,
    UnlockNode,
    TriggerSync,
    ListDomainSyncProgress,
    LatestCursor,
    StorageOverview,
    HostReclaimStorage,
    RecoverNodeStorage,
    ExportSpaceContent,
    InspectPairingBundle,
    InspectInvitationBundle,
    InspectRecoveryAssistBundle,
    InspectRecoveryCard,
    CreateNodeIdentity,
    ExportRecoveryCard,
    ExportRecoveryCardFile,
    RecoverNodeIdentity,
    CreateRecoveryAssistBundle,
    ListDevices,
    RequestManagementHandover,
    RetireDevice,
    CreatePairingOffer,
    JoinPairing,
    EnrolleePairingStatus,
    ResetEnrolleePairing,
    ListPairings,
    ApprovePairing,
    RejectPairing,
    DismissPairing,
    ListSpaces,
    BeginCreateSpace,
    CommitCreateSpace,
    AbortCreateSpace,
    RemoveSpace,
    HostTouchSpaceHot,
    ClaimInvitation,
    ListPendingInvitations,
    CancelPendingInvitation,
    ReadSysAsset,
    ProcSpawnWorkbench,
    ProcSessionSnapshotJson,
    ProcSpawnInstance,
    ProcCloseInstance,
    ProcReportSurfaceCrashed,
    ProcSpawnServiceUnit,
    HostProcKill,
    PermissionsCommitApproval,
    PortalListSpacePickerEntries,
    PortalGrantPickedSpaceHandle,
    PortalGrantPickedSpaceSaveFile,
    SrvReportProviderLaunchError,
    SrvSetContractBindingByHost,
    HostSpaceFsStat,
    HostSpaceFsReaddir,
    HostSpaceFsRead,
    HostSpaceFsWrite,
    HostSpaceFsMkdir,
    HostSpaceFsRemove,
    HostSpaceFsCreateLog,
    HostSpaceFsAppendLog,
    HostSpaceFsMutateLog,
    HostSpaceFsReadLog,
    BlindCustodianStatus,
    BlindCreateAccessToken,
    BlindListAccessTokens,
    BlindRevokeAccessToken,
    BlindUpdateAccessTokenQuota,
    BlindListDedicatedNodes,
    BlindAddDedicatedNode,
    BlindRemoveDedicatedNode,
    PushAgentPublicStatus,
    PushIssueInviteUri,
    PushGetClientStatus,
    PushSetCustomAgent,
    PushClearCustomAgent,
    PushSetMutedDomain,
    PushSetPreferences,
    PushUpdateDeviceSubscription,
    PushTriggerSync,
}

impl HostAdminOp {
    pub const fn remote_policy(self) -> RemoteCommandPolicy {
        match self {
            // Host-local OS filesystem paths, direct node lifecycle, and sensitive push
            // credential / subscription mutations are strictly blocked over remote transport.
            Self::OpenNode
            | Self::CloseNode
            | Self::CloseAccountsWorkspace
            | Self::ExportSpaceContent
            | Self::ExportRecoveryCardFile
            | Self::PushIssueInviteUri
            | Self::PushSetCustomAgent
            | Self::PushClearCustomAgent
            | Self::PushSetMutedDomain
            | Self::PushSetPreferences
            | Self::PushUpdateDeviceSubscription
            | Self::PushTriggerSync => RemoteCommandPolicy::Denied,

            // Workspace commands that open or reopen nodes must pin all operator-controlled
            // filesystem and network flags from server config.
            Self::OpenAccountsWorkspace
            | Self::CreateAccountSlot
            | Self::ReopenAccount
            | Self::RemoveAccount => RemoteCommandPolicy::PinWorkspaceAndNodeConfig,

            // Account-metadata commands must pin `rootDir` from server config.
            Self::SetActiveAccount | Self::RenameAccount | Self::UpdateClientPreferences => {
                RemoteCommandPolicy::PinWorkspaceRoot
            }

            // Explicitly allowlisted remote host-shell operations (never accept raw host OS paths).
            Self::NodeStatus
            | Self::UnlockNode
            | Self::TriggerSync
            | Self::ListDomainSyncProgress
            | Self::LatestCursor
            | Self::StorageOverview
            | Self::HostReclaimStorage
            | Self::RecoverNodeStorage
            | Self::InspectPairingBundle
            | Self::InspectInvitationBundle
            | Self::InspectRecoveryAssistBundle
            | Self::InspectRecoveryCard
            | Self::CreateNodeIdentity
            | Self::ExportRecoveryCard
            | Self::RecoverNodeIdentity
            | Self::CreateRecoveryAssistBundle
            | Self::ListDevices
            | Self::RequestManagementHandover
            | Self::RetireDevice
            | Self::CreatePairingOffer
            | Self::JoinPairing
            | Self::EnrolleePairingStatus
            | Self::ResetEnrolleePairing
            | Self::ListPairings
            | Self::ApprovePairing
            | Self::RejectPairing
            | Self::DismissPairing
            | Self::ListSpaces
            | Self::BeginCreateSpace
            | Self::CommitCreateSpace
            | Self::AbortCreateSpace
            | Self::RemoveSpace
            | Self::HostTouchSpaceHot
            | Self::ClaimInvitation
            | Self::ListPendingInvitations
            | Self::CancelPendingInvitation
            | Self::ReadSysAsset
            | Self::ProcSpawnWorkbench
            | Self::ProcSessionSnapshotJson
            | Self::ProcSpawnInstance
            | Self::ProcCloseInstance
            | Self::ProcReportSurfaceCrashed
            | Self::ProcSpawnServiceUnit
            | Self::HostProcKill
            | Self::PermissionsCommitApproval
            | Self::PortalListSpacePickerEntries
            | Self::PortalGrantPickedSpaceHandle
            | Self::PortalGrantPickedSpaceSaveFile
            | Self::SrvReportProviderLaunchError
            | Self::SrvSetContractBindingByHost
            | Self::HostSpaceFsStat
            | Self::HostSpaceFsReaddir
            | Self::HostSpaceFsRead
            | Self::HostSpaceFsWrite
            | Self::HostSpaceFsMkdir
            | Self::HostSpaceFsRemove
            | Self::HostSpaceFsCreateLog
            | Self::HostSpaceFsAppendLog
            | Self::HostSpaceFsMutateLog
            | Self::HostSpaceFsReadLog
            | Self::BlindCustodianStatus
            | Self::BlindCreateAccessToken
            | Self::BlindListAccessTokens
            | Self::BlindRevokeAccessToken
            | Self::BlindUpdateAccessTokenQuota
            | Self::BlindListDedicatedNodes
            | Self::BlindAddDedicatedNode
            | Self::BlindRemoveDedicatedNode
            | Self::PushAgentPublicStatus
            | Self::PushGetClientStatus => RemoteCommandPolicy::Allowed,
        }
    }
}

/// Process-scoped syscalls requiring a mandatory `pid` / `callerPid` verified by the kernel.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessSyscall {
    SetStorageQuota,
    ReclaimStorage,
    TouchSpaceHot,
    ProcKill,
    ProcCheckHttpTarget,
    PermissionsQuery,
    PermissionsPrepareRequest,
    PermissionsRevokeSelf,
    PermissionsListForActor,
    PermissionsPrepareHostMutation,
    PermissionsSetByHost,
    PortalRegisterExternalMount,
    PortalUnregisterExternalMount,
    SysResolveOpen,
    SysCommitOpen,
    SrvListInstances,
    SrvListContractProviders,
    SrvConnect,
    SrvConnectTarget,
    SrvReady,
    SrvUnready,
    SrvDisconnect,
    SrvSendFrame,
    SrvCall,
    FsStat,
    FsReaddir,
    FsRead,
    FsWrite,
    FsWriteWithPolicy,
    FsMkdir,
    FsRemove,
    FsRename,
    FsOpen,
    FsReadRange,
    FsClose,
    FsWatch,
    FsUnwatch,
    FsWriteCas,
    FsBeginWrite,
    FsWriteChunk,
    FsCommitWrite,
    FsAbortWrite,
    FsReadTips,
    FsReadVersion,
    FsMergeWrite,
    FsFileHistory,
    FsCreateLog,
    FsAppendLog,
    FsMutateLog,
    FsReadLog,
    ShellExec,
    ShellPtyOpen,
    ShellPtyWrite,
    ShellPtyResize,
    ShellPtyTranscript,
    ShellPtyClose,
    ShellReset,
}

/// Complete typed classification of every command accepted by the host dispatcher.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostCommand {
    Admin(HostAdminOp),
    Syscall(ProcessSyscall),
}

impl HostCommand {
    /// Parses a wire command name into its typed domain classification.
    /// Returns `None` for any unknown command (fail closed).
    pub fn parse(command: &str) -> Option<Self> {
        match command {
            // HostAdminOp: Accounts, workspace & node lifecycle
            "open_accounts_workspace" => Some(Self::Admin(HostAdminOp::OpenAccountsWorkspace)),
            "create_account_slot" => Some(Self::Admin(HostAdminOp::CreateAccountSlot)),
            "reopen_account" => Some(Self::Admin(HostAdminOp::ReopenAccount)),
            "set_active_account" => Some(Self::Admin(HostAdminOp::SetActiveAccount)),
            "rename_account" => Some(Self::Admin(HostAdminOp::RenameAccount)),
            "remove_account" => Some(Self::Admin(HostAdminOp::RemoveAccount)),
            "update_client_preferences" => Some(Self::Admin(HostAdminOp::UpdateClientPreferences)),
            "close_accounts_workspace" => Some(Self::Admin(HostAdminOp::CloseAccountsWorkspace)),
            "open_node" => Some(Self::Admin(HostAdminOp::OpenNode)),
            "close_node" => Some(Self::Admin(HostAdminOp::CloseNode)),
            "node_status" => Some(Self::Admin(HostAdminOp::NodeStatus)),
            "unlock_node" => Some(Self::Admin(HostAdminOp::UnlockNode)),
            "trigger_sync" => Some(Self::Admin(HostAdminOp::TriggerSync)),
            "list_domain_sync_progress" => Some(Self::Admin(HostAdminOp::ListDomainSyncProgress)),
            "latest_cursor" => Some(Self::Admin(HostAdminOp::LatestCursor)),
            "storage_overview" => Some(Self::Admin(HostAdminOp::StorageOverview)),
            "host_reclaim_storage" => Some(Self::Admin(HostAdminOp::HostReclaimStorage)),
            "recover_node_storage" => Some(Self::Admin(HostAdminOp::RecoverNodeStorage)),
            "export_space_content" => Some(Self::Admin(HostAdminOp::ExportSpaceContent)),

            // HostAdminOp: Identity, recovery, devices, pairing & Spaces
            "inspect_pairing_bundle" => Some(Self::Admin(HostAdminOp::InspectPairingBundle)),
            "inspect_invitation_bundle" => Some(Self::Admin(HostAdminOp::InspectInvitationBundle)),
            "inspect_recovery_assist_bundle" => {
                Some(Self::Admin(HostAdminOp::InspectRecoveryAssistBundle))
            }
            "inspect_recovery_card" => Some(Self::Admin(HostAdminOp::InspectRecoveryCard)),
            "create_node_identity" => Some(Self::Admin(HostAdminOp::CreateNodeIdentity)),
            "export_recovery_card" => Some(Self::Admin(HostAdminOp::ExportRecoveryCard)),
            "export_recovery_card_file" => Some(Self::Admin(HostAdminOp::ExportRecoveryCardFile)),
            "recover_node_identity" => Some(Self::Admin(HostAdminOp::RecoverNodeIdentity)),
            "create_recovery_assist_bundle" => {
                Some(Self::Admin(HostAdminOp::CreateRecoveryAssistBundle))
            }
            "list_devices" => Some(Self::Admin(HostAdminOp::ListDevices)),
            "request_management_handover" => {
                Some(Self::Admin(HostAdminOp::RequestManagementHandover))
            }
            "retire_device" => Some(Self::Admin(HostAdminOp::RetireDevice)),
            "create_pairing_offer" => Some(Self::Admin(HostAdminOp::CreatePairingOffer)),
            "join_pairing" => Some(Self::Admin(HostAdminOp::JoinPairing)),
            "enrollee_pairing_status" => Some(Self::Admin(HostAdminOp::EnrolleePairingStatus)),
            "reset_enrollee_pairing" => Some(Self::Admin(HostAdminOp::ResetEnrolleePairing)),
            "list_pairings" => Some(Self::Admin(HostAdminOp::ListPairings)),
            "approve_pairing" => Some(Self::Admin(HostAdminOp::ApprovePairing)),
            "reject_pairing" => Some(Self::Admin(HostAdminOp::RejectPairing)),
            "dismiss_pairing" => Some(Self::Admin(HostAdminOp::DismissPairing)),
            "list_spaces" => Some(Self::Admin(HostAdminOp::ListSpaces)),
            "begin_create_space" => Some(Self::Admin(HostAdminOp::BeginCreateSpace)),
            "commit_create_space" => Some(Self::Admin(HostAdminOp::CommitCreateSpace)),
            "abort_create_space" => Some(Self::Admin(HostAdminOp::AbortCreateSpace)),
            "remove_space" => Some(Self::Admin(HostAdminOp::RemoveSpace)),
            "host_touch_space_hot" => Some(Self::Admin(HostAdminOp::HostTouchSpaceHot)),
            "claim_invitation" => Some(Self::Admin(HostAdminOp::ClaimInvitation)),
            "list_pending_invitations" => Some(Self::Admin(HostAdminOp::ListPendingInvitations)),
            "cancel_pending_invitation" => Some(Self::Admin(HostAdminOp::CancelPendingInvitation)),
            "read_sys_asset" => Some(Self::Admin(HostAdminOp::ReadSysAsset)),

            // HostAdminOp: Trusted host process lifecycle, approval commits, pickers & Space FS
            "proc_spawn_workbench" => Some(Self::Admin(HostAdminOp::ProcSpawnWorkbench)),
            "proc_session_snapshot_json" => Some(Self::Admin(HostAdminOp::ProcSessionSnapshotJson)),
            "proc_spawn_instance" => Some(Self::Admin(HostAdminOp::ProcSpawnInstance)),
            "proc_close_instance" => Some(Self::Admin(HostAdminOp::ProcCloseInstance)),
            "proc_report_surface_crashed" => {
                Some(Self::Admin(HostAdminOp::ProcReportSurfaceCrashed))
            }
            "proc_spawn_service_unit" => Some(Self::Admin(HostAdminOp::ProcSpawnServiceUnit)),
            "host_proc_kill" => Some(Self::Admin(HostAdminOp::HostProcKill)),
            "permissions_commit_approval" => {
                Some(Self::Admin(HostAdminOp::PermissionsCommitApproval))
            }
            "portal_list_space_picker_entries" => {
                Some(Self::Admin(HostAdminOp::PortalListSpacePickerEntries))
            }
            "portal_grant_picked_space_handle" => {
                Some(Self::Admin(HostAdminOp::PortalGrantPickedSpaceHandle))
            }
            "portal_grant_picked_space_save_file" => {
                Some(Self::Admin(HostAdminOp::PortalGrantPickedSpaceSaveFile))
            }
            "srv_report_provider_launch_error" => {
                Some(Self::Admin(HostAdminOp::SrvReportProviderLaunchError))
            }
            "srv_set_contract_binding_by_host" => {
                Some(Self::Admin(HostAdminOp::SrvSetContractBindingByHost))
            }
            "host_space_fs_stat" => Some(Self::Admin(HostAdminOp::HostSpaceFsStat)),
            "host_space_fs_readdir" => Some(Self::Admin(HostAdminOp::HostSpaceFsReaddir)),
            "host_space_fs_read" => Some(Self::Admin(HostAdminOp::HostSpaceFsRead)),
            "host_space_fs_write" => Some(Self::Admin(HostAdminOp::HostSpaceFsWrite)),
            "host_space_fs_mkdir" => Some(Self::Admin(HostAdminOp::HostSpaceFsMkdir)),
            "host_space_fs_remove" => Some(Self::Admin(HostAdminOp::HostSpaceFsRemove)),
            "host_space_fs_create_log" => Some(Self::Admin(HostAdminOp::HostSpaceFsCreateLog)),
            "host_space_fs_append_log" => Some(Self::Admin(HostAdminOp::HostSpaceFsAppendLog)),
            "host_space_fs_mutate_log" => Some(Self::Admin(HostAdminOp::HostSpaceFsMutateLog)),
            "host_space_fs_read_log" => Some(Self::Admin(HostAdminOp::HostSpaceFsReadLog)),
            "blind_custodian_status" => Some(Self::Admin(HostAdminOp::BlindCustodianStatus)),
            "blind_create_access_token" => Some(Self::Admin(HostAdminOp::BlindCreateAccessToken)),
            "blind_list_access_tokens" => Some(Self::Admin(HostAdminOp::BlindListAccessTokens)),
            "blind_revoke_access_token" => Some(Self::Admin(HostAdminOp::BlindRevokeAccessToken)),
            "blind_update_access_token_quota" => {
                Some(Self::Admin(HostAdminOp::BlindUpdateAccessTokenQuota))
            }
            "blind_list_dedicated_nodes" => Some(Self::Admin(HostAdminOp::BlindListDedicatedNodes)),
            "blind_add_dedicated_node" => Some(Self::Admin(HostAdminOp::BlindAddDedicatedNode)),
            "blind_remove_dedicated_node" => {
                Some(Self::Admin(HostAdminOp::BlindRemoveDedicatedNode))
            }
            "push_agent_public_status" => Some(Self::Admin(HostAdminOp::PushAgentPublicStatus)),
            "push_issue_invite_uri" => Some(Self::Admin(HostAdminOp::PushIssueInviteUri)),
            "push_get_client_status" => Some(Self::Admin(HostAdminOp::PushGetClientStatus)),
            "push_set_custom_agent" => Some(Self::Admin(HostAdminOp::PushSetCustomAgent)),
            "push_clear_custom_agent" => Some(Self::Admin(HostAdminOp::PushClearCustomAgent)),
            "push_set_muted_domain" => Some(Self::Admin(HostAdminOp::PushSetMutedDomain)),
            "push_set_preferences" => Some(Self::Admin(HostAdminOp::PushSetPreferences)),
            "push_update_device_subscription" => {
                Some(Self::Admin(HostAdminOp::PushUpdateDeviceSubscription))
            }
            "push_trigger_sync" => Some(Self::Admin(HostAdminOp::PushTriggerSync)),

            // ProcessSyscall: Mandatory `pid` / `callerPid` kernel-authorized calls
            "set_storage_quota" => Some(Self::Syscall(ProcessSyscall::SetStorageQuota)),
            "reclaim_storage" => Some(Self::Syscall(ProcessSyscall::ReclaimStorage)),
            "touch_space_hot" => Some(Self::Syscall(ProcessSyscall::TouchSpaceHot)),
            "proc_kill" => Some(Self::Syscall(ProcessSyscall::ProcKill)),
            "proc_check_http_target" => Some(Self::Syscall(ProcessSyscall::ProcCheckHttpTarget)),
            "permissions_query" => Some(Self::Syscall(ProcessSyscall::PermissionsQuery)),
            "permissions_prepare_request" => {
                Some(Self::Syscall(ProcessSyscall::PermissionsPrepareRequest))
            }
            "permissions_revoke_self" => Some(Self::Syscall(ProcessSyscall::PermissionsRevokeSelf)),
            "permissions_list_for_actor" => {
                Some(Self::Syscall(ProcessSyscall::PermissionsListForActor))
            }
            "permissions_prepare_host_mutation" => Some(Self::Syscall(
                ProcessSyscall::PermissionsPrepareHostMutation,
            )),
            "permissions_set_by_host" => Some(Self::Syscall(ProcessSyscall::PermissionsSetByHost)),
            "portal_register_external_mount" => {
                Some(Self::Syscall(ProcessSyscall::PortalRegisterExternalMount))
            }
            "portal_unregister_external_mount" => {
                Some(Self::Syscall(ProcessSyscall::PortalUnregisterExternalMount))
            }
            "sys_resolve_open" => Some(Self::Syscall(ProcessSyscall::SysResolveOpen)),
            "sys_commit_open" => Some(Self::Syscall(ProcessSyscall::SysCommitOpen)),
            "srv_list_instances" => Some(Self::Syscall(ProcessSyscall::SrvListInstances)),
            "srv_list_contract_providers" => {
                Some(Self::Syscall(ProcessSyscall::SrvListContractProviders))
            }
            "srv_connect" => Some(Self::Syscall(ProcessSyscall::SrvConnect)),
            "srv_connect_target" => Some(Self::Syscall(ProcessSyscall::SrvConnectTarget)),
            "srv_ready" => Some(Self::Syscall(ProcessSyscall::SrvReady)),
            "srv_unready" => Some(Self::Syscall(ProcessSyscall::SrvUnready)),
            "srv_disconnect" => Some(Self::Syscall(ProcessSyscall::SrvDisconnect)),
            "srv_send_frame" => Some(Self::Syscall(ProcessSyscall::SrvSendFrame)),
            "srv_call" | "srv_call_with_handles" => Some(Self::Syscall(ProcessSyscall::SrvCall)),
            "fs_stat" => Some(Self::Syscall(ProcessSyscall::FsStat)),
            "fs_readdir" => Some(Self::Syscall(ProcessSyscall::FsReaddir)),
            "fs_read" => Some(Self::Syscall(ProcessSyscall::FsRead)),
            "fs_write" => Some(Self::Syscall(ProcessSyscall::FsWrite)),
            "fs_write_with_policy" => Some(Self::Syscall(ProcessSyscall::FsWriteWithPolicy)),
            "fs_mkdir" => Some(Self::Syscall(ProcessSyscall::FsMkdir)),
            "fs_remove" => Some(Self::Syscall(ProcessSyscall::FsRemove)),
            "fs_rename" => Some(Self::Syscall(ProcessSyscall::FsRename)),
            "fs_open" => Some(Self::Syscall(ProcessSyscall::FsOpen)),
            "fs_read_range" => Some(Self::Syscall(ProcessSyscall::FsReadRange)),
            "fs_close" => Some(Self::Syscall(ProcessSyscall::FsClose)),
            "fs_watch" => Some(Self::Syscall(ProcessSyscall::FsWatch)),
            "fs_unwatch" => Some(Self::Syscall(ProcessSyscall::FsUnwatch)),
            "fs_write_cas" => Some(Self::Syscall(ProcessSyscall::FsWriteCas)),
            "fs_begin_write" => Some(Self::Syscall(ProcessSyscall::FsBeginWrite)),
            "fs_write_chunk" => Some(Self::Syscall(ProcessSyscall::FsWriteChunk)),
            "fs_commit_write" => Some(Self::Syscall(ProcessSyscall::FsCommitWrite)),
            "fs_abort_write" => Some(Self::Syscall(ProcessSyscall::FsAbortWrite)),
            "fs_read_tips" => Some(Self::Syscall(ProcessSyscall::FsReadTips)),
            "fs_read_version" => Some(Self::Syscall(ProcessSyscall::FsReadVersion)),
            "fs_merge_write" => Some(Self::Syscall(ProcessSyscall::FsMergeWrite)),
            "fs_file_history" => Some(Self::Syscall(ProcessSyscall::FsFileHistory)),
            "fs_create_log" => Some(Self::Syscall(ProcessSyscall::FsCreateLog)),
            "fs_append_log" => Some(Self::Syscall(ProcessSyscall::FsAppendLog)),
            "fs_mutate_log" => Some(Self::Syscall(ProcessSyscall::FsMutateLog)),
            "fs_read_log" => Some(Self::Syscall(ProcessSyscall::FsReadLog)),
            "shell_exec" => Some(Self::Syscall(ProcessSyscall::ShellExec)),
            "shell_pty_open" => Some(Self::Syscall(ProcessSyscall::ShellPtyOpen)),
            "shell_pty_write" => Some(Self::Syscall(ProcessSyscall::ShellPtyWrite)),
            "shell_pty_resize" => Some(Self::Syscall(ProcessSyscall::ShellPtyResize)),
            "shell_pty_transcript" => Some(Self::Syscall(ProcessSyscall::ShellPtyTranscript)),
            "shell_pty_close" => Some(Self::Syscall(ProcessSyscall::ShellPtyClose)),
            "shell_reset" => Some(Self::Syscall(ProcessSyscall::ShellReset)),
            _ => None,
        }
    }

    pub const fn remote_policy(self) -> RemoteCommandPolicy {
        match self {
            Self::Admin(op) => op.remote_policy(),
            Self::Syscall(_) => RemoteCommandPolicy::Allowed,
        }
    }
}

fn parse_params<T: DeserializeOwned>(params: Value) -> Result<T, ClientError> {
    let normalized = if params.is_null() { json!({}) } else { params };
    serde_json::from_value(normalized)
        .map_err(|e| ClientError::invalid_input(format!("invalid host command params: {e}")))
}

fn take_bytes(
    binary: &mut Option<Vec<u8>>,
    fallback: Option<Vec<u8>>,
    field: &str,
) -> Result<Vec<u8>, ClientError> {
    binary
        .take()
        .or(fallback)
        .ok_or_else(|| ClientError::invalid_input(format!("missing binary payload '{field}'")))
}

// -----------------------------------------------------------------------------
// Typed Command Parameter Structs
// -----------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NodeIdParams {
    node_id: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NodeCallerPidParams {
    node_id: u64,
    caller_pid: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OpenAccountsParams {
    root_dir: String,
    #[serde(default)]
    key_file: Option<String>,
    #[serde(default)]
    bind_addr: Option<String>,
    #[serde(default)]
    no_relay: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CreateAccountSlotParams {
    root_dir: String,
    #[serde(default)]
    key_file: Option<String>,
    #[serde(default)]
    bind_addr: Option<String>,
    #[serde(default)]
    no_relay: bool,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReopenAccountParams {
    root_dir: String,
    account_id: String,
    #[serde(default)]
    key_file: Option<String>,
    #[serde(default)]
    bind_addr: Option<String>,
    #[serde(default)]
    no_relay: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct AccountIdParams {
    root_dir: String,
    account_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RenameAccountParams {
    root_dir: String,
    account_id: String,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NetworkPreferencesInput {
    #[serde(default)]
    use_official_relays: Option<bool>,
    #[serde(default)]
    custom_relay_urls: Option<Vec<String>>,
    #[serde(default)]
    enable_lan_discovery: Option<bool>,
    #[serde(default)]
    assist_offline_sync: Option<bool>,
    #[serde(default)]
    offline_sync_cache_mb: Option<u64>,
    #[serde(default)]
    offline_sync_per_mailbox_mb: Option<u32>,
    #[serde(default)]
    blind_file_cache_mb: Option<u64>,
    #[serde(default)]
    per_source_file_cache_mb: Option<u32>,
    #[serde(default)]
    blind_custodian_whitelist_only: Option<bool>,
    #[serde(default)]
    auto_blind_file_max_mb: Option<u32>,
    #[serde(default)]
    blind_dedicated_only: Option<bool>,
    #[serde(default)]
    push_agent_mode: Option<PushAgentModeKind>,
    #[serde(default)]
    push_agent_allowed_rules: Option<Vec<String>>,
    #[serde(default)]
    push_agent_max_mailboxes_per_client: Option<u16>,
    #[serde(default)]
    push_agent_allow_preview_forwarding: Option<bool>,
    #[serde(default)]
    push_agent_allow_private_lan_targets: Option<bool>,
    #[serde(default)]
    push_agent_vapid_subject: Option<String>,
    #[serde(default)]
    android_foreground_sync_enabled: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PushIssueInviteUriParams {
    node_id: u64,
    label: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PushSetCustomAgentParams {
    node_id: u64,
    #[serde(alias = "uri")]
    agent_uri: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PushSetMutedDomainParams {
    node_id: u64,
    domain_id: String,
    muted: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PushSetPreferencesParams {
    node_id: u64,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    preview_enabled: Option<bool>,
    #[serde(default)]
    include_personal_on_third_party: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PushUpdateDeviceSubscriptionParams {
    node_id: u64,
    #[serde(default)]
    target: Option<PushDeviceTargetInput>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BlindCreateAccessTokenParams {
    node_id: u64,
    label: String,
    #[serde(default)]
    quota_mb: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BlindRevokeAccessTokenParams {
    node_id: u64,
    token_id_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BlindUpdateAccessTokenQuotaParams {
    node_id: u64,
    token_id_hex: String,
    #[serde(default)]
    quota_mb: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BlindAddDedicatedNodeParams {
    node_id: u64,
    connection_uri: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BlindRemoveDedicatedNodeParams {
    node_id: u64,
    endpoint_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ClientPreferencesInput {
    #[serde(default)]
    theme_mode: ClientThemeMode,
    #[serde(default)]
    locale: ClientLocale,
    #[serde(default)]
    ui_scale_mode: ClientUiScaleMode,
    #[serde(default = "default_ui_scale_pct")]
    ui_scale_pct: u16,
    #[serde(default)]
    surface_prefs: BTreeMap<String, String>,
    #[serde(default)]
    network: Option<NetworkPreferencesInput>,
}

const fn default_ui_scale_pct() -> u16 {
    super::model::DEFAULT_UI_SCALE_PCT
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct UpdateClientPreferencesParams {
    root_dir: String,
    preferences: ClientPreferencesInput,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RootDirParams {
    root_dir: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct OpenNodeParams {
    data_dir: String,
    #[serde(default)]
    key_file: Option<String>,
    #[serde(default)]
    bind_addr: Option<String>,
    #[serde(default)]
    no_relay: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SetStorageQuotaParams {
    node_id: u64,
    caller_pid: u64,
    #[serde(default)]
    quota_bytes: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExportSpaceParams {
    node_id: u64,
    space_hex: String,
    dest_dir: String,
    #[serde(default)]
    source_path: Option<String>,
    #[serde(default)]
    exclude_dir_names: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BundleHexParams {
    bundle_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InspectRecoveryCardParams {
    #[serde(default)]
    card_input: Option<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExportRecoveryCardRequestParams {
    node_id: u64,
    #[serde(default)]
    password: Option<String>,
    #[serde(default)]
    hint: Option<String>,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExportRecoveryCardFileParams {
    target_path: String,
    disallowed_data_dir: String,
    #[serde(default)]
    card_bytes: Option<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RecoverIdentityParams {
    node_id: u64,
    #[serde(default)]
    card_input: Option<Vec<u8>>,
    #[serde(default)]
    password: String,
    #[serde(default)]
    assist_bundle_hex: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct RetireDeviceParams {
    node_id: u64,
    device_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NodeBundleHexParams {
    node_id: u64,
    bundle_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CeremonyHexParams {
    node_id: u64,
    ceremony_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BeginCreateSpaceParams {
    node_id: u64,
    #[serde(default)]
    space_hex: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct StagedSpaceParams {
    node_id: u64,
    staging_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SpaceHexParams {
    node_id: u64,
    space_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TouchSpaceHotParams {
    node_id: u64,
    caller_pid: u64,
    space_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CancelInvitationParams {
    node_id: u64,
    invitation_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ReadSysAssetParams {
    path: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SpawnWorkbenchParams {
    node_id: u64,
    #[serde(default = "default_target_kind")]
    target: TargetKindInfo,
}

const fn default_target_kind() -> TargetKindInfo {
    TargetKindInfo::SessionGraphical
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SessionSnapshotParams {
    node_id: u64,
    workbench_pid: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SpawnInstanceParams {
    node_id: u64,
    workbench_pid: u64,
    #[serde(default)]
    source_space_hex: Option<String>,
    app_id: String,
    #[serde(default = "default_launch_origin")]
    launch_origin: LaunchOriginKind,
    #[serde(default)]
    source_surface: Option<String>,
    #[serde(default)]
    focus_grant: Option<String>,
    #[serde(default)]
    seat_epoch: Option<u64>,
}

const fn default_launch_origin() -> LaunchOriginKind {
    LaunchOriginKind::Launcher
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CloseInstanceParams {
    node_id: u64,
    workbench_pid: u64,
    instance_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct NodePidParams {
    node_id: u64,
    pid: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProcKillByPidParams {
    node_id: u64,
    caller_pid: u64,
    pid: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SpawnServiceUnitParams {
    node_id: u64,
    app_id: String,
    #[serde(default)]
    source_space_hex: Option<String>,
    unit_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CheckHttpTargetParams {
    node_id: u64,
    pid: u64,
    scheme: HttpSchemeKind,
    host: String,
    port: NonZeroU16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PermissionTargetParams {
    node_id: u64,
    pid: u64,
    target: PermissionTargetInput,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PermissionCommitParams {
    node_id: u64,
    pid: u64,
    approval_id: String,
    decision: PermissionDecisionKind,
    #[serde(default)]
    space_binding: Option<SpaceBindingInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PermissionPrepareHostMutationParams {
    node_id: u64,
    caller_pid: u64,
    package_ref_key: String,
    unit_id: String,
    target: PermissionTargetInput,
    decision: PermissionDecisionKind,
    #[serde(default)]
    space_binding: Option<SpaceBindingInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PermissionSetByHostForPidParams {
    node_id: u64,
    caller_pid: u64,
    approval_id: String,
    package_ref_key: String,
    unit_id: String,
    target: PermissionTargetInput,
    decision: PermissionDecisionKind,
    #[serde(default)]
    space_binding: Option<SpaceBindingInfo>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PortalListPickerParams {
    node_id: u64,
    space_hex: String,
    subpath: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PortalGrantSpaceHandleParams {
    node_id: u64,
    pid: u64,
    space_hex: String,
    subpath: String,
    kind: HandleResourceKindInfo,
    #[serde(default)]
    writable: bool,
    #[serde(default)]
    persistent: bool,
    #[serde(default)]
    display_name_override: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PortalGrantSpaceSaveFileParams {
    node_id: u64,
    pid: u64,
    space_hex: String,
    dir_subpath: String,
    file_name: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PortalRegisterExternalMountParams {
    node_id: u64,
    pid: u64,
    handle_id: String,
    writable: bool,
    #[serde(default)]
    source_label: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PortalUnregisterExternalMountParams {
    node_id: u64,
    pid: u64,
    handle_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SysResolveOpenParams {
    node_id: u64,
    caller_pid: u64,
    path: String,
    action: OpenActionKind,
    #[serde(default)]
    force_chooser: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SysCommitOpenParams {
    node_id: u64,
    caller_pid: u64,
    desktop_pid: u64,
    path: String,
    action: OpenActionKind,
    target_app_id: String,
    #[serde(default)]
    target_source_space_hex: Option<String>,
    #[serde(default)]
    save_binding: Option<SaveBindingSpec>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SrvContractParams {
    node_id: u64,
    pid: u64,
    contract: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SrvConnectParams {
    node_id: u64,
    pid: u64,
    service_id: String,
    #[serde(default)]
    version_range: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SrvConnectTargetParams {
    node_id: u64,
    pid: u64,
    target: ServiceTargetInput,
    #[serde(default)]
    version_range: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SrvContractsParams {
    node_id: u64,
    pid: u64,
    contracts: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SrvReportLaunchErrorParams {
    node_id: u64,
    request_id: String,
    error_code: ClientErrorCode,
    message: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SrvDisconnectParams {
    node_id: u64,
    pid: u64,
    connection_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SrvSendFrameParams {
    node_id: u64,
    pid: u64,
    connection_id: String,
    frame: ServiceFrameInput,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SrvCallParams {
    node_id: u64,
    pid: u64,
    connection_id: String,
    method: String,
    #[serde(default)]
    params_json: String,
    #[serde(default)]
    binary_payload: Option<Vec<u8>>,
    #[serde(default)]
    handles: Vec<ServiceHandleAttachmentInput>,
    #[serde(default)]
    host_approval_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct SrvSetContractBindingParams {
    node_id: u64,
    pid: u64,
    scope: BindingScopeKind,
    contract: String,
    target_package_id: String,
    #[serde(default)]
    target_source_space_hex: Option<String>,
    #[serde(default)]
    target_unit_id: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsPathParams {
    node_id: u64,
    pid: u64,
    path: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsWriteParams {
    node_id: u64,
    pid: u64,
    path: String,
    #[serde(default)]
    data: Option<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsWritePolicyParams {
    node_id: u64,
    pid: u64,
    path: String,
    #[serde(default)]
    data: Option<Vec<u8>>,
    write_policy: FsWritePolicy,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsMkdirParams {
    node_id: u64,
    pid: u64,
    path: String,
    #[serde(default)]
    write_policy: Option<FsWritePolicy>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsRenameParams {
    node_id: u64,
    pid: u64,
    from: String,
    to: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsOpenParams {
    node_id: u64,
    pid: u64,
    path: String,
    #[serde(default)]
    writable: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsReadRangeParams {
    node_id: u64,
    pid: u64,
    handle_id: u64,
    offset: u64,
    len: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsCloseParams {
    node_id: u64,
    pid: u64,
    handle_id: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsWatchParams {
    node_id: u64,
    pid: u64,
    path: String,
    #[serde(default)]
    recursive: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsUnwatchParams {
    node_id: u64,
    pid: u64,
    watch_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsWriteCasParams {
    node_id: u64,
    pid: u64,
    path: String,
    #[serde(default)]
    data: Option<Vec<u8>>,
    #[serde(default)]
    expected_version_hex: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsBeginWriteParams {
    node_id: u64,
    pid: u64,
    path: String,
    #[serde(default)]
    expected_version_hex: Option<String>,
    #[serde(default)]
    total_size: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsWriteChunkParams {
    node_id: u64,
    pid: u64,
    session_id: String,
    offset: u64,
    #[serde(default)]
    data: Option<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsSessionParams {
    node_id: u64,
    pid: u64,
    session_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsReadVersionParams {
    node_id: u64,
    pid: u64,
    path: String,
    version_hex: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsMergeWriteParams {
    node_id: u64,
    pid: u64,
    path: String,
    parent_version_hexes: Vec<String>,
    #[serde(default)]
    data: Option<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsCreateLogParams {
    node_id: u64,
    pid: u64,
    path: String,
    #[serde(default)]
    flags: u8,
    #[serde(default)]
    write_policy: Option<FsWritePolicy>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HostSpaceFsPathParams {
    node_id: u64,
    target: HostSpaceFsTarget,
    path: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HostSpaceFsWriteParams {
    node_id: u64,
    target: HostSpaceFsTarget,
    path: String,
    #[serde(default)]
    data: Option<Vec<u8>>,
    #[serde(default)]
    write_policy: Option<FsWritePolicy>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HostSpaceFsMkdirParams {
    node_id: u64,
    target: HostSpaceFsTarget,
    path: String,
    #[serde(default)]
    write_policy: Option<FsWritePolicy>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HostSpaceFsCreateLogParams {
    node_id: u64,
    target: HostSpaceFsTarget,
    path: String,
    #[serde(default)]
    flags: u8,
    #[serde(default)]
    write_policy: Option<FsWritePolicy>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HostSpaceFsAppendLogParams {
    node_id: u64,
    target: HostSpaceFsTarget,
    path: String,
    #[serde(default)]
    body: Option<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HostSpaceFsMutateLogParams {
    node_id: u64,
    target: HostSpaceFsTarget,
    path: String,
    owner_hex: String,
    nonce_hex: String,
    parent_record_hexes: Vec<String>,
    op: FsLogMutationOpInfo,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct HostSpaceFsReadLogParams {
    node_id: u64,
    target: HostSpaceFsTarget,
    path: String,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default = "default_log_limit")]
    limit: u32,
    #[serde(default = "default_log_direction")]
    direction: FsLogReadDirectionKind,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsAppendLogParams {
    node_id: u64,
    pid: u64,
    path: String,
    #[serde(default)]
    body: Option<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsMutateLogParams {
    node_id: u64,
    pid: u64,
    path: String,
    owner_hex: String,
    nonce_hex: String,
    parent_record_hexes: Vec<String>,
    op: FsLogMutationOpInfo,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct FsReadLogParams {
    node_id: u64,
    pid: u64,
    path: String,
    #[serde(default)]
    cursor: Option<String>,
    #[serde(default = "default_log_limit")]
    limit: u32,
    #[serde(default = "default_log_direction")]
    direction: FsLogReadDirectionKind,
}

const fn default_log_limit() -> u32 {
    50
}

const fn default_log_direction() -> FsLogReadDirectionKind {
    FsLogReadDirectionKind::Forward
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ShellExecParams {
    node_id: u64,
    pid: u64,
    #[serde(default)]
    cwd: Option<String>,
    command: String,
    #[serde(default)]
    read_only: bool,
    #[serde(default)]
    allowed_roots: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ShellPtyOpenParams {
    node_id: u64,
    pid: u64,
    #[serde(default)]
    initial_cwd: Option<String>,
    rows: u16,
    cols: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ShellPtyWriteParams {
    node_id: u64,
    pid: u64,
    pty_id: u64,
    #[serde(default)]
    input: Option<Vec<u8>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ShellPtyResizeParams {
    node_id: u64,
    pid: u64,
    pty_id: u64,
    rows: u16,
    cols: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ShellPtyIdParams {
    node_id: u64,
    pid: u64,
    pty_id: u64,
}

// -----------------------------------------------------------------------------
// Typed Domain Dispatchers (zero cloning of `params` or `binary`)
// -----------------------------------------------------------------------------

async fn dispatch_admin_accounts_node_and_spaces(
    op: HostAdminOp,
    params: Value,
    binary: &mut Option<Vec<u8>>,
) -> Result<HostDispatchResponse, ClientError> {
    match op {
        HostAdminOp::OpenAccountsWorkspace => {
            let p: OpenAccountsParams = parse_params(params)?;
            let out =
                accounts::open_accounts_workspace(p.root_dir, p.key_file, p.bind_addr, p.no_relay)
                    .await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::CreateAccountSlot => {
            let p: CreateAccountSlotParams = parse_params(params)?;
            let out = accounts::create_account_slot(
                p.root_dir,
                p.key_file,
                p.bind_addr,
                p.no_relay,
                p.label,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::ReopenAccount => {
            let p: ReopenAccountParams = parse_params(params)?;
            let out = accounts::reopen_account(
                p.root_dir,
                p.account_id,
                p.key_file,
                p.bind_addr,
                p.no_relay,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::SetActiveAccount => {
            let p: AccountIdParams = parse_params(params)?;
            let out = accounts::set_active_account(p.root_dir, p.account_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::RenameAccount => {
            let p: RenameAccountParams = parse_params(params)?;
            let out = accounts::rename_account(p.root_dir, p.account_id, p.label).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::RemoveAccount => {
            let p: ReopenAccountParams = parse_params(params)?;
            let out = accounts::remove_account(
                p.root_dir,
                p.account_id,
                p.key_file,
                p.bind_addr,
                p.no_relay,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::UpdateClientPreferences => {
            let p: UpdateClientPreferencesParams = parse_params(params)?;
            let ui_scale_pct = UiScalePct::try_new(p.preferences.ui_scale_pct, "ui_scale_pct")?;
            let network_patch = match p.preferences.network {
                Some(net) => NetworkPreferencesPatch {
                    use_official_relays: net.use_official_relays,
                    custom_relay_urls: net.custom_relay_urls,
                    enable_lan_discovery: net.enable_lan_discovery,
                    assist_offline_sync: net.assist_offline_sync,
                    offline_sync_cache_mb: net.offline_sync_cache_mb,
                    offline_sync_per_mailbox_mb: net.offline_sync_per_mailbox_mb,
                    blind_file_cache_mb: net.blind_file_cache_mb,
                    per_source_file_cache_mb: net.per_source_file_cache_mb,
                    blind_custodian_whitelist_only: net.blind_custodian_whitelist_only,
                    auto_blind_file_max_mb: net.auto_blind_file_max_mb,
                    blind_dedicated_only: net.blind_dedicated_only,
                    push_agent_mode: net.push_agent_mode,
                    push_agent_allowed_rules: net.push_agent_allowed_rules,
                    push_agent_max_mailboxes_per_client: net.push_agent_max_mailboxes_per_client,
                    push_agent_allow_preview_forwarding: net.push_agent_allow_preview_forwarding,
                    push_agent_allow_private_lan_targets: net.push_agent_allow_private_lan_targets,
                    push_agent_vapid_subject: net.push_agent_vapid_subject,
                    android_foreground_sync_enabled: net.android_foreground_sync_enabled,
                },
                None => NetworkPreferencesPatch::default(),
            };
            let out = accounts::update_client_preferences_with_network_patch(
                p.root_dir,
                p.preferences.theme_mode,
                p.preferences.locale,
                p.preferences.ui_scale_mode,
                ui_scale_pct,
                p.preferences.surface_prefs,
                network_patch,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::CloseAccountsWorkspace => {
            let p: RootDirParams = parse_params(params)?;
            accounts::close_accounts_workspace(p.root_dir).await?;
            Ok(HostDispatchResponse::empty())
        }
        HostAdminOp::OpenNode => {
            let p: OpenNodeParams = parse_params(params)?;
            let node_id = host::open_node(p.data_dir, p.key_file, p.bind_addr, p.no_relay).await?;
            HostDispatchResponse::json(node_id)
        }
        HostAdminOp::CloseNode => {
            let p: NodeIdParams = parse_params(params)?;
            host::close_node(p.node_id).await?;
            Ok(HostDispatchResponse::empty())
        }
        HostAdminOp::NodeStatus => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::node_status(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::UnlockNode => {
            let p: NodeIdParams = parse_params(params)?;
            host::unlock_node(p.node_id).await?;
            Ok(HostDispatchResponse::empty())
        }
        HostAdminOp::TriggerSync => {
            let p: NodeIdParams = parse_params(params)?;
            host::trigger_sync(p.node_id).await?;
            Ok(HostDispatchResponse::empty())
        }
        HostAdminOp::ListDomainSyncProgress => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::list_domain_sync_progress(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::LatestCursor => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::latest_cursor(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::StorageOverview => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::storage_overview(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::HostReclaimStorage => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::reclaim_storage(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::RecoverNodeStorage => {
            let p: NodeIdParams = parse_params(params)?;
            host::recover_node_storage(p.node_id).await?;
            Ok(HostDispatchResponse::empty())
        }
        HostAdminOp::ExportSpaceContent => {
            let p: ExportSpaceParams = parse_params(params)?;
            let out = host::export_space_content(
                p.node_id,
                p.space_hex,
                p.dest_dir,
                p.source_path,
                p.exclude_dir_names,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::InspectPairingBundle => {
            let p: BundleHexParams = parse_params(params)?;
            let out = bundle::inspect_pairing_bundle(&p.bundle_hex)?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::InspectInvitationBundle => {
            let p: BundleHexParams = parse_params(params)?;
            let out = bundle::inspect_invitation_bundle(&p.bundle_hex)?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::InspectRecoveryAssistBundle => {
            let p: BundleHexParams = parse_params(params)?;
            let out = bundle::inspect_recovery_assist_bundle(&p.bundle_hex)?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::InspectRecoveryCard => {
            let p: InspectRecoveryCardParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.card_input, "cardInput")?;
            let out = host::inspect_recovery_card(bytes)?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::CreateNodeIdentity => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::create_node_identity(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::ExportRecoveryCard => {
            let p: ExportRecoveryCardRequestParams = parse_params(params)?;
            let out = host::export_recovery_card(p.node_id, p.password, p.hint, p.label).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::ExportRecoveryCardFile => {
            let p: ExportRecoveryCardFileParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.card_bytes, "cardBytes")?;
            host::export_recovery_card_file(p.target_path, p.disallowed_data_dir, bytes)?;
            Ok(HostDispatchResponse::empty())
        }
        HostAdminOp::RecoverNodeIdentity => {
            let p: RecoverIdentityParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.card_input, "cardInput")?;
            let out =
                host::recover_node_identity(p.node_id, bytes, p.password, p.assist_bundle_hex)
                    .await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::CreateRecoveryAssistBundle => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::create_recovery_assist_bundle(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::ListDevices => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::list_devices(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::RequestManagementHandover => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::request_management_handover(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::RetireDevice => {
            let p: RetireDeviceParams = parse_params(params)?;
            let out = host::retire_device(p.node_id, p.device_hex).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::CreatePairingOffer => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::create_pairing_offer(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::JoinPairing => {
            let p: NodeBundleHexParams = parse_params(params)?;
            let out = host::join_pairing(p.node_id, p.bundle_hex).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::EnrolleePairingStatus => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::enrollee_pairing_status(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::ResetEnrolleePairing => {
            let p: NodeIdParams = parse_params(params)?;
            host::reset_enrollee_pairing(p.node_id).await?;
            Ok(HostDispatchResponse::empty())
        }
        HostAdminOp::ListPairings => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::list_pairings(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::ApprovePairing => {
            let p: CeremonyHexParams = parse_params(params)?;
            let out = host::approve_pairing(p.node_id, p.ceremony_hex).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::RejectPairing => {
            let p: CeremonyHexParams = parse_params(params)?;
            let out = host::reject_pairing(p.node_id, p.ceremony_hex).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::DismissPairing => {
            let p: CeremonyHexParams = parse_params(params)?;
            host::dismiss_pairing(p.node_id, p.ceremony_hex).await?;
            Ok(HostDispatchResponse::empty())
        }
        HostAdminOp::ListSpaces => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::list_spaces(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::BeginCreateSpace => {
            let p: BeginCreateSpaceParams = parse_params(params)?;
            let out = host::begin_create_space(p.node_id, p.space_hex).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::CommitCreateSpace => {
            let p: StagedSpaceParams = parse_params(params)?;
            let out = host::commit_create_space(p.node_id, p.staging_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::AbortCreateSpace => {
            let p: StagedSpaceParams = parse_params(params)?;
            host::abort_create_space(p.node_id, p.staging_id).await?;
            Ok(HostDispatchResponse::empty())
        }
        HostAdminOp::RemoveSpace => {
            let p: SpaceHexParams = parse_params(params)?;
            host::remove_space(p.node_id, p.space_hex).await?;
            Ok(HostDispatchResponse::empty())
        }
        HostAdminOp::HostTouchSpaceHot => {
            let p: SpaceHexParams = parse_params(params)?;
            host::touch_space_hot(p.node_id, p.space_hex).await?;
            Ok(HostDispatchResponse::empty())
        }
        HostAdminOp::ClaimInvitation => {
            let p: NodeBundleHexParams = parse_params(params)?;
            let out = host::claim_invitation(p.node_id, p.bundle_hex).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::ListPendingInvitations => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::list_pending_invitations(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::CancelPendingInvitation => {
            let p: CancelInvitationParams = parse_params(params)?;
            host::cancel_pending_invitation(p.node_id, p.invitation_hex).await?;
            Ok(HostDispatchResponse::empty())
        }
        HostAdminOp::ReadSysAsset => {
            let p: ReadSysAssetParams = parse_params(params)?;
            let bytes = host::read_sys_asset(p.path).await?;
            HostDispatchResponse::json_with_binary(json!({ "size": bytes.len() }), Some(bytes))
        }
        other => Box::pin(dispatch_admin_host_runtime(other, params, binary)).await,
    }
}

async fn dispatch_admin_host_runtime(
    op: HostAdminOp,
    params: Value,
    binary: &mut Option<Vec<u8>>,
) -> Result<HostDispatchResponse, ClientError> {
    match op {
        HostAdminOp::ProcSpawnWorkbench => {
            let p: SpawnWorkbenchParams = parse_params(params)?;
            let out = host::proc_spawn_workbench(p.node_id, p.target).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::ProcSessionSnapshotJson => {
            let p: SessionSnapshotParams = parse_params(params)?;
            let out = host::proc_session_snapshot_json(p.node_id, p.workbench_pid).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::ProcSpawnInstance => {
            let p: SpawnInstanceParams = parse_params(params)?;
            let out = host::proc_spawn_instance(
                p.node_id,
                p.workbench_pid,
                p.source_space_hex,
                p.app_id,
                p.launch_origin,
                p.source_surface,
                p.focus_grant,
                p.seat_epoch,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::ProcCloseInstance => {
            let p: CloseInstanceParams = parse_params(params)?;
            let out = host::proc_close_instance(p.node_id, p.workbench_pid, p.instance_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::ProcReportSurfaceCrashed => {
            let p: NodePidParams = parse_params(params)?;
            let out = host::proc_report_surface_crashed(p.node_id, p.pid).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::ProcSpawnServiceUnit => {
            let p: SpawnServiceUnitParams = parse_params(params)?;
            let out =
                host::proc_spawn_service_unit(p.node_id, p.app_id, p.source_space_hex, p.unit_id)
                    .await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::HostProcKill => {
            let p: NodePidParams = parse_params(params)?;
            let out = host::proc_kill(p.node_id, p.pid).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::PermissionsCommitApproval => {
            let p: PermissionCommitParams = parse_params(params)?;
            let out = host::permissions_commit_approval(
                p.node_id,
                p.pid,
                p.approval_id,
                p.decision,
                p.space_binding,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::PortalListSpacePickerEntries => {
            let p: PortalListPickerParams = parse_params(params)?;
            let out =
                host::portal_list_space_picker_entries(p.node_id, p.space_hex, p.subpath).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::PortalGrantPickedSpaceHandle => {
            let p: PortalGrantSpaceHandleParams = parse_params(params)?;
            let out = host::portal_grant_picked_space_handle(
                p.node_id,
                p.pid,
                p.space_hex,
                p.subpath,
                p.kind,
                p.writable,
                p.persistent,
                p.display_name_override,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::PortalGrantPickedSpaceSaveFile => {
            let p: PortalGrantSpaceSaveFileParams = parse_params(params)?;
            let out = host::portal_grant_picked_space_save_file(
                p.node_id,
                p.pid,
                p.space_hex,
                p.dir_subpath,
                p.file_name,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::SrvReportProviderLaunchError => {
            let p: SrvReportLaunchErrorParams = parse_params(params)?;
            let out = host::srv_report_provider_launch_error(
                p.node_id,
                p.request_id,
                p.error_code,
                p.message,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::SrvSetContractBindingByHost => {
            let p: SrvSetContractBindingParams = parse_params(params)?;
            host::srv_set_contract_binding_by_host(
                p.node_id,
                p.pid,
                p.scope,
                p.contract,
                p.target_package_id,
                p.target_source_space_hex,
                p.target_unit_id,
            )
            .await?;
            Ok(HostDispatchResponse::empty())
        }
        HostAdminOp::HostSpaceFsStat => {
            let p: HostSpaceFsPathParams = parse_params(params)?;
            let out = host::host_space_fs_stat(p.node_id, p.target, p.path).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::HostSpaceFsReaddir => {
            let p: HostSpaceFsPathParams = parse_params(params)?;
            let out = host::host_space_fs_readdir(p.node_id, p.target, p.path).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::HostSpaceFsRead => {
            let p: HostSpaceFsPathParams = parse_params(params)?;
            let bytes = host::host_space_fs_read(p.node_id, p.target, p.path).await?;
            HostDispatchResponse::json_with_binary(json!({ "size": bytes.len() }), Some(bytes))
        }
        HostAdminOp::HostSpaceFsWrite => {
            let p: HostSpaceFsWriteParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.data, "data")?;
            host::host_space_fs_write(p.node_id, p.target, p.path, bytes, p.write_policy).await?;
            Ok(HostDispatchResponse::empty())
        }
        HostAdminOp::HostSpaceFsMkdir => {
            let p: HostSpaceFsMkdirParams = parse_params(params)?;
            host::host_space_fs_mkdir(p.node_id, p.target, p.path, p.write_policy).await?;
            Ok(HostDispatchResponse::empty())
        }
        HostAdminOp::HostSpaceFsRemove => {
            let p: HostSpaceFsPathParams = parse_params(params)?;
            host::host_space_fs_remove(p.node_id, p.target, p.path).await?;
            Ok(HostDispatchResponse::empty())
        }
        HostAdminOp::HostSpaceFsCreateLog => {
            let p: HostSpaceFsCreateLogParams = parse_params(params)?;
            host::host_space_fs_create_log(p.node_id, p.target, p.path, p.flags, p.write_policy)
                .await?;
            Ok(HostDispatchResponse::empty())
        }
        HostAdminOp::HostSpaceFsAppendLog => {
            let p: HostSpaceFsAppendLogParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.body, "body")?;
            let out = host::host_space_fs_append_log(p.node_id, p.target, p.path, bytes).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::HostSpaceFsMutateLog => {
            let p: HostSpaceFsMutateLogParams = parse_params(params)?;
            let out = host::host_space_fs_mutate_log(
                p.node_id,
                p.target,
                p.path,
                p.owner_hex,
                p.nonce_hex,
                p.parent_record_hexes,
                p.op,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::HostSpaceFsReadLog => {
            let p: HostSpaceFsReadLogParams = parse_params(params)?;
            let out = host::host_space_fs_read_log(
                p.node_id,
                p.target,
                p.path,
                p.cursor,
                p.limit,
                p.direction,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        other => Box::pin(dispatch_admin_blind(other, params)).await,
    }
}

async fn dispatch_admin_blind(
    op: HostAdminOp,
    params: Value,
) -> Result<HostDispatchResponse, ClientError> {
    match op {
        HostAdminOp::BlindCustodianStatus => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::blind_custodian_status(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::BlindCreateAccessToken => {
            let p: BlindCreateAccessTokenParams = parse_params(params)?;
            let out = host::blind_create_access_token(p.node_id, p.label, p.quota_mb).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::BlindListAccessTokens => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::blind_list_access_tokens(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::BlindRevokeAccessToken => {
            let p: BlindRevokeAccessTokenParams = parse_params(params)?;
            let out = host::blind_revoke_access_token(p.node_id, p.token_id_hex).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::BlindUpdateAccessTokenQuota => {
            let p: BlindUpdateAccessTokenQuotaParams = parse_params(params)?;
            let out = host::blind_update_access_token_quota(p.node_id, p.token_id_hex, p.quota_mb)
                .await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::BlindListDedicatedNodes => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::blind_list_dedicated_nodes(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::BlindAddDedicatedNode => {
            let p: BlindAddDedicatedNodeParams = parse_params(params)?;
            let out = host::blind_add_dedicated_node(p.node_id, p.connection_uri).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::BlindRemoveDedicatedNode => {
            let p: BlindRemoveDedicatedNodeParams = parse_params(params)?;
            let out = host::blind_remove_dedicated_node(p.node_id, p.endpoint_hex).await?;
            HostDispatchResponse::json(out)
        }
        other => Box::pin(dispatch_admin_push(other, params)).await,
    }
}

async fn dispatch_admin_push(
    op: HostAdminOp,
    params: Value,
) -> Result<HostDispatchResponse, ClientError> {
    match op {
        HostAdminOp::PushAgentPublicStatus => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::push_agent_public_status(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::PushIssueInviteUri => {
            let p: PushIssueInviteUriParams = parse_params(params)?;
            let out = host::push_issue_invite_uri(p.node_id, p.label).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::PushGetClientStatus => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::push_get_client_status(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::PushSetCustomAgent => {
            let p: PushSetCustomAgentParams = parse_params(params)?;
            let out = host::push_set_custom_agent(p.node_id, p.agent_uri).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::PushClearCustomAgent => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::push_clear_custom_agent(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::PushSetMutedDomain => {
            let p: PushSetMutedDomainParams = parse_params(params)?;
            let out = host::push_set_muted_domain(p.node_id, p.domain_id, p.muted).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::PushSetPreferences => {
            let p: PushSetPreferencesParams = parse_params(params)?;
            let out = host::push_set_preferences(
                p.node_id,
                p.enabled,
                p.preview_enabled,
                p.include_personal_on_third_party,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::PushUpdateDeviceSubscription => {
            let p: PushUpdateDeviceSubscriptionParams = parse_params(params)?;
            let out = host::push_update_device_subscription(p.node_id, p.target).await?;
            HostDispatchResponse::json(out)
        }
        HostAdminOp::PushTriggerSync => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::push_trigger_sync(p.node_id).await?;
            HostDispatchResponse::json(out)
        }
        _ => Err(ClientError::internal("unhandled host admin op")),
    }
}

async fn dispatch_process_control_and_srv(
    syscall: ProcessSyscall,
    params: Value,
    binary: &mut Option<Vec<u8>>,
) -> Result<HostDispatchResponse, ClientError> {
    match syscall {
        ProcessSyscall::SetStorageQuota => {
            let p: SetStorageQuotaParams = parse_params(params)?;
            let out =
                host::set_storage_quota_for_pid(p.node_id, p.caller_pid, p.quota_bytes).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::ReclaimStorage => {
            let p: NodeCallerPidParams = parse_params(params)?;
            let out = host::reclaim_storage_for_pid(p.node_id, p.caller_pid).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::TouchSpaceHot => {
            let p: TouchSpaceHotParams = parse_params(params)?;
            host::touch_space_hot_for_pid(p.node_id, p.caller_pid, p.space_hex).await?;
            Ok(HostDispatchResponse::empty())
        }
        ProcessSyscall::ProcKill => {
            let p: ProcKillByPidParams = parse_params(params)?;
            let out = host::proc_kill_by_pid(p.node_id, p.caller_pid, p.pid).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::ProcCheckHttpTarget => {
            let p: CheckHttpTargetParams = parse_params(params)?;
            let out =
                host::proc_check_http_target(p.node_id, p.pid, p.scheme, p.host, p.port).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::PermissionsQuery => {
            let p: PermissionTargetParams = parse_params(params)?;
            let out = host::permissions_query(p.node_id, p.pid, p.target).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::PermissionsPrepareRequest => {
            let p: PermissionTargetParams = parse_params(params)?;
            let out = host::permissions_prepare_request(p.node_id, p.pid, p.target).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::PermissionsRevokeSelf => {
            let p: PermissionTargetParams = parse_params(params)?;
            let out = host::permissions_revoke_self(p.node_id, p.pid, p.target).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::PermissionsListForActor => {
            let p: NodeCallerPidParams = parse_params(params)?;
            let out = host::permissions_list_for_actor_by_pid(p.node_id, p.caller_pid).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::PermissionsPrepareHostMutation => {
            let p: PermissionPrepareHostMutationParams = parse_params(params)?;
            let approval_id = host::permissions_prepare_host_mutation(
                p.node_id,
                p.caller_pid,
                p.package_ref_key,
                p.unit_id,
                p.target,
                p.decision,
                p.space_binding,
            )
            .await?;
            HostDispatchResponse::json(json!({ "approvalId": approval_id }))
        }
        ProcessSyscall::PermissionsSetByHost => {
            let p: PermissionSetByHostForPidParams = parse_params(params)?;
            let out = host::permissions_set_by_host_for_pid(
                p.node_id,
                p.caller_pid,
                p.approval_id,
                p.package_ref_key,
                p.unit_id,
                p.target,
                p.decision,
                p.space_binding,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::PortalRegisterExternalMount => {
            let p: PortalRegisterExternalMountParams = parse_params(params)?;
            let out = host::portal_register_external_mount(
                p.node_id,
                p.pid,
                p.handle_id,
                p.writable,
                p.source_label,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::PortalUnregisterExternalMount => {
            let p: PortalUnregisterExternalMountParams = parse_params(params)?;
            let out = host::portal_unregister_external_mount(p.node_id, p.pid, p.handle_id).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::SysResolveOpen => {
            let p: SysResolveOpenParams = parse_params(params)?;
            let out =
                host::sys_resolve_open(p.node_id, p.caller_pid, p.path, p.action, p.force_chooser)
                    .await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::SysCommitOpen => {
            let p: SysCommitOpenParams = parse_params(params)?;
            let out = host::sys_commit_open(
                p.node_id,
                p.caller_pid,
                p.desktop_pid,
                p.path,
                p.action,
                p.target_app_id,
                p.target_source_space_hex,
                p.save_binding,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::SrvListInstances => {
            let p: SrvContractParams = parse_params(params)?;
            let out = host::srv_list_instances(p.node_id, p.pid, p.contract).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::SrvListContractProviders => {
            let p: SrvContractParams = parse_params(params)?;
            let out = host::srv_list_contract_providers(p.node_id, p.pid, p.contract).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::SrvConnect => {
            let p: SrvConnectParams = parse_params(params)?;
            let out = host::srv_connect(p.node_id, p.pid, p.service_id, p.version_range).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::SrvConnectTarget => {
            let p: SrvConnectTargetParams = parse_params(params)?;
            let out = host::srv_connect_target(p.node_id, p.pid, p.target, p.version_range).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::SrvReady => {
            let p: SrvContractsParams = parse_params(params)?;
            host::srv_ready(p.node_id, p.pid, p.contracts).await?;
            Ok(HostDispatchResponse::empty())
        }
        ProcessSyscall::SrvUnready => {
            let p: SrvContractsParams = parse_params(params)?;
            host::srv_unready(p.node_id, p.pid, p.contracts).await?;
            Ok(HostDispatchResponse::empty())
        }
        ProcessSyscall::SrvDisconnect => {
            let p: SrvDisconnectParams = parse_params(params)?;
            host::srv_disconnect(p.node_id, p.pid, p.connection_id).await?;
            Ok(HostDispatchResponse::empty())
        }
        ProcessSyscall::SrvSendFrame => {
            let p: SrvSendFrameParams = parse_params(params)?;
            let bin = binary.take();
            let frame = match (p.frame, bin) {
                (
                    ServiceFrameInput::CallChunk {
                        call_id,
                        data_json,
                        binary_payload,
                    },
                    bin,
                ) => ServiceFrameInput::CallChunk {
                    call_id,
                    data_json,
                    binary_payload: bin.or(binary_payload),
                },
                (
                    ServiceFrameInput::CallReply {
                        call_id,
                        data_json,
                        binary_payload,
                        handles,
                    },
                    bin,
                ) => ServiceFrameInput::CallReply {
                    call_id,
                    data_json,
                    binary_payload: bin.or(binary_payload),
                    handles,
                },
                (
                    ServiceFrameInput::Emit {
                        event_name,
                        data_json,
                        binary_payload,
                    },
                    bin,
                ) => ServiceFrameInput::Emit {
                    event_name,
                    data_json,
                    binary_payload: bin.or(binary_payload),
                },
                (other, _) => other,
            };
            host::srv_send_frame(p.node_id, p.pid, p.connection_id, frame).await?;
            Ok(HostDispatchResponse::empty())
        }
        ProcessSyscall::SrvCall => {
            let p: SrvCallParams = parse_params(params)?;
            let payload = binary.take().or(p.binary_payload);
            let out = host::srv_call_with_handles(
                p.node_id,
                p.pid,
                p.connection_id,
                p.method,
                p.params_json,
                payload,
                p.handles,
                p.host_approval_id,
            )
            .await?;
            let (bin_key, bin_bytes) = match out.binary {
                Some(b) => (Some(b.key), Some(b.payload)),
                None => (None, None),
            };
            HostDispatchResponse::json_with_binary(
                json!({
                    "resultJson": out.result_json,
                    "binaryKey": bin_key,
                    "pendingApproval": out.pending_approval,
                }),
                bin_bytes,
            )
        }
        other => Box::pin(dispatch_process_fs_and_shell(other, params, binary)).await,
    }
}

async fn dispatch_process_fs_and_shell(
    syscall: ProcessSyscall,
    params: Value,
    binary: &mut Option<Vec<u8>>,
) -> Result<HostDispatchResponse, ClientError> {
    match syscall {
        ProcessSyscall::FsStat => {
            let p: FsPathParams = parse_params(params)?;
            let out = host::fs_stat(p.node_id, p.pid, p.path).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::FsReaddir => {
            let p: FsPathParams = parse_params(params)?;
            let out = host::fs_readdir(p.node_id, p.pid, p.path).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::FsRead => {
            let p: FsPathParams = parse_params(params)?;
            let bytes = host::fs_read(p.node_id, p.pid, p.path).await?;
            HostDispatchResponse::json_with_binary(json!({ "size": bytes.len() }), Some(bytes))
        }
        ProcessSyscall::FsWrite => {
            let p: FsWriteParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.data, "data")?;
            host::fs_write(p.node_id, p.pid, p.path, bytes).await?;
            Ok(HostDispatchResponse::empty())
        }
        ProcessSyscall::FsWriteWithPolicy => {
            let p: FsWritePolicyParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.data, "data")?;
            host::fs_write_with_policy(p.node_id, p.pid, p.path, bytes, p.write_policy).await?;
            Ok(HostDispatchResponse::empty())
        }
        ProcessSyscall::FsMkdir => {
            let p: FsMkdirParams = parse_params(params)?;
            host::fs_mkdir(p.node_id, p.pid, p.path, p.write_policy).await?;
            Ok(HostDispatchResponse::empty())
        }
        ProcessSyscall::FsRemove => {
            let p: FsPathParams = parse_params(params)?;
            host::fs_remove(p.node_id, p.pid, p.path).await?;
            Ok(HostDispatchResponse::empty())
        }
        ProcessSyscall::FsRename => {
            let p: FsRenameParams = parse_params(params)?;
            host::fs_rename(p.node_id, p.pid, p.from, p.to).await?;
            Ok(HostDispatchResponse::empty())
        }
        ProcessSyscall::FsOpen => {
            let p: FsOpenParams = parse_params(params)?;
            let out = host::fs_open(p.node_id, p.pid, p.path, p.writable).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::FsReadRange => {
            let p: FsReadRangeParams = parse_params(params)?;
            let chunk = host::fs_read_range(p.node_id, p.pid, p.handle_id, p.offset, p.len).await?;
            HostDispatchResponse::json_with_binary(
                json!({
                    "totalSize": chunk.total_size,
                    "eof": chunk.eof,
                }),
                Some(chunk.data),
            )
        }
        ProcessSyscall::FsClose => {
            let p: FsCloseParams = parse_params(params)?;
            host::fs_close(p.node_id, p.pid, p.handle_id).await?;
            Ok(HostDispatchResponse::empty())
        }
        ProcessSyscall::FsWatch => {
            let p: FsWatchParams = parse_params(params)?;
            let out = host::fs_watch(p.node_id, p.pid, p.path, p.recursive).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::FsUnwatch => {
            let p: FsUnwatchParams = parse_params(params)?;
            let unwatched = host::fs_unwatch(p.node_id, p.pid, p.watch_id).await?;
            HostDispatchResponse::json(json!({ "unwatched": unwatched }))
        }
        ProcessSyscall::FsWriteCas => {
            let p: FsWriteCasParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.data, "data")?;
            let out =
                host::fs_write_cas(p.node_id, p.pid, p.path, bytes, p.expected_version_hex).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::FsBeginWrite => {
            let p: FsBeginWriteParams = parse_params(params)?;
            let out = host::fs_begin_write(
                p.node_id,
                p.pid,
                p.path,
                p.expected_version_hex,
                p.total_size,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::FsWriteChunk => {
            let p: FsWriteChunkParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.data, "data")?;
            let out = host::fs_write_chunk(p.node_id, p.pid, p.session_id, p.offset, bytes).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::FsCommitWrite => {
            let p: FsSessionParams = parse_params(params)?;
            let out = host::fs_commit_write(p.node_id, p.pid, p.session_id).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::FsAbortWrite => {
            let p: FsSessionParams = parse_params(params)?;
            host::fs_abort_write(p.node_id, p.pid, p.session_id).await?;
            Ok(HostDispatchResponse::empty())
        }
        ProcessSyscall::FsReadTips => {
            let p: FsPathParams = parse_params(params)?;
            let out = host::fs_read_tips(p.node_id, p.pid, p.path).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::FsReadVersion => {
            let p: FsReadVersionParams = parse_params(params)?;
            let bytes = host::fs_read_version(p.node_id, p.pid, p.path, p.version_hex).await?;
            HostDispatchResponse::json_with_binary(json!({ "size": bytes.len() }), Some(bytes))
        }
        ProcessSyscall::FsMergeWrite => {
            let p: FsMergeWriteParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.data, "data")?;
            let out = host::fs_merge_write(p.node_id, p.pid, p.path, p.parent_version_hexes, bytes)
                .await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::FsFileHistory => {
            let p: FsPathParams = parse_params(params)?;
            let out = host::fs_file_history(p.node_id, p.pid, p.path).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::FsCreateLog => {
            let p: FsCreateLogParams = parse_params(params)?;
            host::fs_create_log(p.node_id, p.pid, p.path, p.flags, p.write_policy).await?;
            Ok(HostDispatchResponse::empty())
        }
        ProcessSyscall::FsAppendLog => {
            let p: FsAppendLogParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.body, "body")?;
            let out = host::fs_append_log(p.node_id, p.pid, p.path, bytes).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::FsMutateLog => {
            let p: FsMutateLogParams = parse_params(params)?;
            let out = host::fs_mutate_log(
                p.node_id,
                p.pid,
                p.path,
                p.owner_hex,
                p.nonce_hex,
                p.parent_record_hexes,
                p.op,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::FsReadLog => {
            let p: FsReadLogParams = parse_params(params)?;
            let out =
                host::fs_read_log(p.node_id, p.pid, p.path, p.cursor, p.limit, p.direction).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::ShellExec => {
            let p: ShellExecParams = parse_params(params)?;
            let out = host::shell_exec(
                p.node_id,
                p.pid,
                p.cwd,
                p.command,
                p.read_only,
                p.allowed_roots,
            )
            .await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::ShellPtyOpen => {
            let p: ShellPtyOpenParams = parse_params(params)?;
            let out = host::shell_pty_open(p.node_id, p.pid, p.initial_cwd, p.rows, p.cols).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::ShellPtyWrite => {
            let p: ShellPtyWriteParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.input, "input")?;
            let out = host::shell_pty_write(p.node_id, p.pid, p.pty_id, bytes).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::ShellPtyResize => {
            let p: ShellPtyResizeParams = parse_params(params)?;
            host::shell_pty_resize(p.node_id, p.pid, p.pty_id, p.rows, p.cols).await?;
            Ok(HostDispatchResponse::empty())
        }
        ProcessSyscall::ShellPtyTranscript => {
            let p: ShellPtyIdParams = parse_params(params)?;
            let out = host::shell_pty_transcript(p.node_id, p.pid, p.pty_id).await?;
            HostDispatchResponse::json(out)
        }
        ProcessSyscall::ShellPtyClose => {
            let p: ShellPtyIdParams = parse_params(params)?;
            host::shell_pty_close(p.node_id, p.pid, p.pty_id).await?;
            Ok(HostDispatchResponse::empty())
        }
        ProcessSyscall::ShellReset => {
            let p: NodePidParams = parse_params(params)?;
            host::shell_reset(p.node_id, p.pid).await?;
            Ok(HostDispatchResponse::empty())
        }
        _ => Err(ClientError::internal("unhandled process syscall")),
    }
}

/// Dispatches an already-classified [`HostCommand`] directly into `space-os` with zero cloning
/// of `params` or `binary`.
pub async fn dispatch_typed_host_command(
    command: HostCommand,
    params: Value,
    mut binary: Option<Vec<u8>>,
) -> Result<HostDispatchResponse, ClientError> {
    match command {
        HostCommand::Admin(op) => {
            Box::pin(dispatch_admin_accounts_node_and_spaces(
                op,
                params,
                &mut binary,
            ))
            .await
        }
        HostCommand::Syscall(syscall) => {
            Box::pin(dispatch_process_control_and_srv(
                syscall,
                params,
                &mut binary,
            ))
            .await
        }
    }
}

/// Parses and dispatches any trusted host command directly into `space-os`.
pub async fn dispatch_host_command(
    command: &str,
    params: Value,
    binary: Option<Vec<u8>>,
) -> Result<HostDispatchResponse, ClientError> {
    let parsed = HostCommand::parse(command)
        .ok_or_else(|| ClientError::not_found(format!("unknown host command '{command}'")))?;
    dispatch_typed_host_command(parsed, params, binary).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unknown_command_and_bad_params_fail_closed() {
        let unknown = dispatch_host_command("does_not_exist", json!({}), None)
            .await
            .expect_err("unknown command must fail");
        assert_eq!(unknown.code, ClientErrorCode::NotFound);

        let bad = dispatch_host_command("node_status", json!({ "unexpected": 1 }), None)
            .await
            .expect_err("unknown param field must fail");
        assert_eq!(bad.code, ClientErrorCode::InvalidInput);
    }

    #[tokio::test]
    async fn process_syscalls_require_mandatory_caller_pid_and_remote_policy_blocks_host_paths() {
        for blocked in [
            "open_node",
            "close_node",
            "close_accounts_workspace",
            "export_space_content",
            "export_recovery_card_file",
        ] {
            let cmd = HostCommand::parse(blocked).expect("known admin op");
            assert!(matches!(cmd, HostCommand::Admin(_)));
            assert_eq!(
                cmd.remote_policy(),
                RemoteCommandPolicy::Denied,
                "{blocked} must be structurally denied over remote transport"
            );
        }

        for pinned_ws in [
            "open_accounts_workspace",
            "create_account_slot",
            "reopen_account",
            "remove_account",
        ] {
            let cmd = HostCommand::parse(pinned_ws).expect("known workspace op");
            assert_eq!(
                cmd.remote_policy(),
                RemoteCommandPolicy::PinWorkspaceAndNodeConfig
            );
        }

        // Calling process-scoped syscalls without mandatory `callerPid` MUST fail closed.
        for (cmd, params) in [
            ("proc_kill", json!({ "nodeId": 1, "pid": 2 })),
            (
                "set_storage_quota",
                json!({ "nodeId": 1, "quotaBytes": 1024 }),
            ),
            ("reclaim_storage", json!({ "nodeId": 1 })),
            (
                "touch_space_hot",
                json!({ "nodeId": 1, "spaceHex": "00".repeat(32) }),
            ),
            ("permissions_list_for_actor", json!({ "nodeId": 1 })),
            (
                "permissions_set_by_host",
                json!({
                    "nodeId": 1,
                    "packageRefKey": "bundled:sys.chat",
                    "unitId": "main",
                    "target": { "kind": "capability", "key": "io:shell" },
                    "decision": "deny"
                }),
            ),
        ] {
            assert!(matches!(
                HostCommand::parse(cmd),
                Some(HostCommand::Syscall(_))
            ));
            let err = dispatch_host_command(cmd, params, None)
                .await
                .expect_err("missing callerPid/approvalId must fail closed");
            assert_eq!(err.code, ClientErrorCode::InvalidInput);
        }

        let touch = HostCommand::parse("host_touch_space_hot").expect("host_touch_space_hot op");
        assert_eq!(touch, HostCommand::Admin(HostAdminOp::HostTouchSpaceHot));
        assert_eq!(touch.remote_policy(), RemoteCommandPolicy::Allowed);

        let bad_touch = dispatch_host_command(
            "touch_space_hot",
            json!({ "nodeId": 1, "callerPid": 1, "spaceHex": "00".repeat(32), "unexpected": true }),
            None,
        )
        .await
        .expect_err("unknown field in touch_space_hot must fail closed");
        assert_eq!(bad_touch.code, ClientErrorCode::InvalidInput);
    }
}
