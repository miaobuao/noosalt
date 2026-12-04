//! Unified JSON + binary command dispatcher over `space-os` host services.
//!
//! Shared directly by both the native Tauri host shell and the Web WASM host bridge
//! so host capabilities have a single implementation with zero duplicated DTO wrappers.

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
    BindingScopeKind, ClientLocale, ClientPreferences, ClientThemeMode, ClientUiScaleMode,
    FsLogMutationOpInfo, FsLogReadDirectionKind, FsWritePolicy, HandleResourceKindInfo,
    HostSpaceFsTarget, HttpSchemeKind, LaunchOriginKind, NetworkPreferences, OpenActionKind,
    PermissionDecisionKind, PermissionTargetInput, SaveBindingSpec, ServiceFrameInput,
    ServiceHandleAttachmentInput, ServiceTargetInput, SpaceBindingInfo, TargetKindInfo, UiScalePct,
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

fn parse_params<T: DeserializeOwned>(params: Value) -> Result<T, ClientError> {
    let normalized = if params.is_null() { json!({}) } else { params };
    serde_json::from_value(normalized)
        .map_err(|e| ClientError::invalid_input(format!("invalid host command params: {e}")))
}

fn take_bytes(
    binary: Option<Vec<u8>>,
    fallback: Option<Vec<u8>>,
    field: &str,
) -> Result<Vec<u8>, ClientError> {
    binary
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
    #[serde(default = "default_true")]
    use_official_relays: bool,
    #[serde(default)]
    custom_relay_urls: Vec<String>,
    #[serde(default = "default_true")]
    enable_lan_discovery: bool,
    #[serde(default)]
    assist_offline_sync: bool,
    #[serde(default = "default_offline_sync_cache_mb")]
    offline_sync_cache_mb: u32,
}

impl Default for NetworkPreferencesInput {
    fn default() -> Self {
        Self {
            use_official_relays: true,
            custom_relay_urls: Vec::new(),
            enable_lan_discovery: true,
            assist_offline_sync: false,
            offline_sync_cache_mb: super::model::DEFAULT_OFFLINE_SYNC_CACHE_MB,
        }
    }
}

const fn default_true() -> bool {
    true
}

const fn default_offline_sync_cache_mb() -> u32 {
    super::model::DEFAULT_OFFLINE_SYNC_CACHE_MB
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
    network: NetworkPreferencesInput,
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
struct PermissionSetByHostParams {
    node_id: u64,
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
// Modular Sub-Dispatchers (boxed to keep every async state machine small)
// -----------------------------------------------------------------------------

async fn dispatch_accounts_and_node(
    command: &str,
    params: Value,
) -> Result<Option<HostDispatchResponse>, ClientError> {
    match command {
        "open_accounts_workspace" => {
            let p: OpenAccountsParams = parse_params(params)?;
            let out =
                accounts::open_accounts_workspace(p.root_dir, p.key_file, p.bind_addr, p.no_relay)
                    .await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "create_account_slot" => {
            let p: CreateAccountSlotParams = parse_params(params)?;
            let out = accounts::create_account_slot(
                p.root_dir,
                p.key_file,
                p.bind_addr,
                p.no_relay,
                p.label,
            )
            .await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "reopen_account" => {
            let p: ReopenAccountParams = parse_params(params)?;
            let out = accounts::reopen_account(
                p.root_dir,
                p.account_id,
                p.key_file,
                p.bind_addr,
                p.no_relay,
            )
            .await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "set_active_account" => {
            let p: AccountIdParams = parse_params(params)?;
            let out = accounts::set_active_account(p.root_dir, p.account_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "rename_account" => {
            let p: RenameAccountParams = parse_params(params)?;
            let out = accounts::rename_account(p.root_dir, p.account_id, p.label).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "remove_account" => {
            let p: ReopenAccountParams = parse_params(params)?;
            let out = accounts::remove_account(
                p.root_dir,
                p.account_id,
                p.key_file,
                p.bind_addr,
                p.no_relay,
            )
            .await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "update_client_preferences" => {
            let p: UpdateClientPreferencesParams = parse_params(params)?;
            let prefs = ClientPreferences {
                theme_mode: p.preferences.theme_mode,
                locale: p.preferences.locale,
                ui_scale_mode: p.preferences.ui_scale_mode,
                ui_scale_pct: UiScalePct::try_new(p.preferences.ui_scale_pct, "ui_scale_pct")?,
                surface_prefs: p.preferences.surface_prefs,
                network: NetworkPreferences {
                    use_official_relays: p.preferences.network.use_official_relays,
                    custom_relay_urls: p.preferences.network.custom_relay_urls,
                    enable_lan_discovery: p.preferences.network.enable_lan_discovery,
                    assist_offline_sync: p.preferences.network.assist_offline_sync,
                    offline_sync_cache_mb: p.preferences.network.offline_sync_cache_mb,
                },
            };
            let out = accounts::update_client_preferences(p.root_dir, prefs).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "close_accounts_workspace" => {
            let p: RootDirParams = parse_params(params)?;
            accounts::close_accounts_workspace(p.root_dir).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "open_node" => {
            let p: OpenNodeParams = parse_params(params)?;
            let node_id = host::open_node(p.data_dir, p.key_file, p.bind_addr, p.no_relay).await?;
            Ok(Some(HostDispatchResponse::json(node_id)?))
        }
        "close_node" => {
            let p: NodeIdParams = parse_params(params)?;
            host::close_node(p.node_id).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "node_status" => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::node_status(p.node_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "unlock_node" => {
            let p: NodeIdParams = parse_params(params)?;
            host::unlock_node(p.node_id).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "trigger_sync" => {
            let p: NodeIdParams = parse_params(params)?;
            host::trigger_sync(p.node_id).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "list_domain_sync_progress" => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::list_domain_sync_progress(p.node_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "latest_cursor" => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::latest_cursor(p.node_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "storage_overview" => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::storage_overview(p.node_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "set_storage_quota" => {
            let p: SetStorageQuotaParams = parse_params(params)?;
            let out = host::set_storage_quota(p.node_id, p.quota_bytes).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "reclaim_storage" => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::reclaim_storage(p.node_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "recover_node_storage" => {
            let p: NodeIdParams = parse_params(params)?;
            host::recover_node_storage(p.node_id).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "export_space_content" => {
            let p: ExportSpaceParams = parse_params(params)?;
            let out = host::export_space_content(
                p.node_id,
                p.space_hex,
                p.dest_dir,
                p.source_path,
                p.exclude_dir_names,
            )
            .await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        _ => Ok(None),
    }
}

async fn dispatch_identity_and_spaces(
    command: &str,
    params: Value,
    binary: Option<Vec<u8>>,
) -> Result<Option<HostDispatchResponse>, ClientError> {
    match command {
        "inspect_pairing_bundle" => {
            let p: BundleHexParams = parse_params(params)?;
            let out = bundle::inspect_pairing_bundle(&p.bundle_hex)?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "inspect_invitation_bundle" => {
            let p: BundleHexParams = parse_params(params)?;
            let out = bundle::inspect_invitation_bundle(&p.bundle_hex)?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "inspect_recovery_assist_bundle" => {
            let p: BundleHexParams = parse_params(params)?;
            let out = bundle::inspect_recovery_assist_bundle(&p.bundle_hex)?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "inspect_recovery_card" => {
            let p: InspectRecoveryCardParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.card_input, "cardInput")?;
            let out = host::inspect_recovery_card(bytes)?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "create_node_identity" => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::create_node_identity(p.node_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "export_recovery_card" => {
            let p: ExportRecoveryCardRequestParams = parse_params(params)?;
            let out = host::export_recovery_card(p.node_id, p.password, p.hint, p.label).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "export_recovery_card_file" => {
            let p: ExportRecoveryCardFileParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.card_bytes, "cardBytes")?;
            host::export_recovery_card_file(p.target_path, p.disallowed_data_dir, bytes)?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "recover_node_identity" => {
            let p: RecoverIdentityParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.card_input, "cardInput")?;
            let out =
                host::recover_node_identity(p.node_id, bytes, p.password, p.assist_bundle_hex)
                    .await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "create_recovery_assist_bundle" => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::create_recovery_assist_bundle(p.node_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "list_devices" => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::list_devices(p.node_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "request_management_handover" => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::request_management_handover(p.node_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "retire_device" => {
            let p: RetireDeviceParams = parse_params(params)?;
            let out = host::retire_device(p.node_id, p.device_hex).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "create_pairing_offer" => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::create_pairing_offer(p.node_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "join_pairing" => {
            let p: NodeBundleHexParams = parse_params(params)?;
            let out = host::join_pairing(p.node_id, p.bundle_hex).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "enrollee_pairing_status" => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::enrollee_pairing_status(p.node_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "reset_enrollee_pairing" => {
            let p: NodeIdParams = parse_params(params)?;
            host::reset_enrollee_pairing(p.node_id).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "list_pairings" => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::list_pairings(p.node_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "approve_pairing" => {
            let p: CeremonyHexParams = parse_params(params)?;
            let out = host::approve_pairing(p.node_id, p.ceremony_hex).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "reject_pairing" => {
            let p: CeremonyHexParams = parse_params(params)?;
            let out = host::reject_pairing(p.node_id, p.ceremony_hex).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "dismiss_pairing" => {
            let p: CeremonyHexParams = parse_params(params)?;
            host::dismiss_pairing(p.node_id, p.ceremony_hex).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "list_spaces" => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::list_spaces(p.node_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "begin_create_space" => {
            let p: BeginCreateSpaceParams = parse_params(params)?;
            let out = host::begin_create_space(p.node_id, p.space_hex).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "commit_create_space" => {
            let p: StagedSpaceParams = parse_params(params)?;
            let out = host::commit_create_space(p.node_id, p.staging_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "abort_create_space" => {
            let p: StagedSpaceParams = parse_params(params)?;
            host::abort_create_space(p.node_id, p.staging_id).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "remove_space" => {
            let p: SpaceHexParams = parse_params(params)?;
            host::remove_space(p.node_id, p.space_hex).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "claim_invitation" => {
            let p: NodeBundleHexParams = parse_params(params)?;
            let out = host::claim_invitation(p.node_id, p.bundle_hex).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "list_pending_invitations" => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::list_pending_invitations(p.node_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "cancel_pending_invitation" => {
            let p: CancelInvitationParams = parse_params(params)?;
            host::cancel_pending_invitation(p.node_id, p.invitation_hex).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "read_sys_asset" => {
            let p: ReadSysAssetParams = parse_params(params)?;
            let bytes = host::read_sys_asset(p.path).await?;
            Ok(Some(HostDispatchResponse::json_with_binary(
                json!({ "size": bytes.len() }),
                Some(bytes),
            )?))
        }
        _ => Ok(None),
    }
}

async fn dispatch_process_and_srv(
    command: &str,
    params: Value,
    binary: Option<Vec<u8>>,
) -> Result<Option<HostDispatchResponse>, ClientError> {
    match command {
        "proc_spawn_workbench" => {
            let p: SpawnWorkbenchParams = parse_params(params)?;
            let out = host::proc_spawn_workbench(p.node_id, p.target).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "proc_session_snapshot_json" => {
            let p: SessionSnapshotParams = parse_params(params)?;
            let out = host::proc_session_snapshot_json(p.node_id, p.workbench_pid).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "proc_spawn_instance" => {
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
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "proc_close_instance" => {
            let p: CloseInstanceParams = parse_params(params)?;
            let out = host::proc_close_instance(p.node_id, p.workbench_pid, p.instance_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "proc_report_surface_crashed" => {
            let p: NodePidParams = parse_params(params)?;
            let out = host::proc_report_surface_crashed(p.node_id, p.pid).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "proc_spawn_service_unit" => {
            let p: SpawnServiceUnitParams = parse_params(params)?;
            let out =
                host::proc_spawn_service_unit(p.node_id, p.app_id, p.source_space_hex, p.unit_id)
                    .await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "proc_kill" => {
            let p: NodePidParams = parse_params(params)?;
            let out = host::proc_kill(p.node_id, p.pid).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "proc_check_http_target" => {
            let p: CheckHttpTargetParams = parse_params(params)?;
            let out =
                host::proc_check_http_target(p.node_id, p.pid, p.scheme, p.host, p.port).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "permissions_query" => {
            let p: PermissionTargetParams = parse_params(params)?;
            let out = host::permissions_query(p.node_id, p.pid, p.target).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "permissions_prepare_request" => {
            let p: PermissionTargetParams = parse_params(params)?;
            let out = host::permissions_prepare_request(p.node_id, p.pid, p.target).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "permissions_commit_approval" => {
            let p: PermissionCommitParams = parse_params(params)?;
            let out = host::permissions_commit_approval(
                p.node_id,
                p.pid,
                p.approval_id,
                p.decision,
                p.space_binding,
            )
            .await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "permissions_revoke_self" => {
            let p: PermissionTargetParams = parse_params(params)?;
            let out = host::permissions_revoke_self(p.node_id, p.pid, p.target).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "permissions_list_for_actor" => {
            let p: NodeIdParams = parse_params(params)?;
            let out = host::permissions_list_for_actor(p.node_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "permissions_set_by_host" => {
            let p: PermissionSetByHostParams = parse_params(params)?;
            let out = host::permissions_set_by_host(
                p.node_id,
                p.package_ref_key,
                p.unit_id,
                p.target,
                p.decision,
                p.space_binding,
            )
            .await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "portal_list_space_picker_entries" => {
            let p: PortalListPickerParams = parse_params(params)?;
            let out =
                host::portal_list_space_picker_entries(p.node_id, p.space_hex, p.subpath).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "portal_grant_picked_space_handle" => {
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
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "portal_grant_picked_space_save_file" => {
            let p: PortalGrantSpaceSaveFileParams = parse_params(params)?;
            let out = host::portal_grant_picked_space_save_file(
                p.node_id,
                p.pid,
                p.space_hex,
                p.dir_subpath,
                p.file_name,
            )
            .await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "portal_register_external_mount" => {
            let p: PortalRegisterExternalMountParams = parse_params(params)?;
            let out = host::portal_register_external_mount(
                p.node_id,
                p.pid,
                p.handle_id,
                p.writable,
                p.source_label,
            )
            .await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "portal_unregister_external_mount" => {
            let p: PortalUnregisterExternalMountParams = parse_params(params)?;
            let out = host::portal_unregister_external_mount(p.node_id, p.pid, p.handle_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "sys_resolve_open" => {
            let p: SysResolveOpenParams = parse_params(params)?;
            let out =
                host::sys_resolve_open(p.node_id, p.caller_pid, p.path, p.action, p.force_chooser)
                    .await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "sys_commit_open" => {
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
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "srv_list_instances" => {
            let p: SrvContractParams = parse_params(params)?;
            let out = host::srv_list_instances(p.node_id, p.pid, p.contract).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "srv_list_contract_providers" => {
            let p: SrvContractParams = parse_params(params)?;
            let out = host::srv_list_contract_providers(p.node_id, p.pid, p.contract).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "srv_connect" => {
            let p: SrvConnectParams = parse_params(params)?;
            let out = host::srv_connect(p.node_id, p.pid, p.service_id, p.version_range).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "srv_connect_target" => {
            let p: SrvConnectTargetParams = parse_params(params)?;
            let out = host::srv_connect_target(p.node_id, p.pid, p.target, p.version_range).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "srv_ready" => {
            let p: SrvContractsParams = parse_params(params)?;
            host::srv_ready(p.node_id, p.pid, p.contracts).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "srv_unready" => {
            let p: SrvContractsParams = parse_params(params)?;
            host::srv_unready(p.node_id, p.pid, p.contracts).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "srv_report_provider_launch_error" => {
            let p: SrvReportLaunchErrorParams = parse_params(params)?;
            let out = host::srv_report_provider_launch_error(
                p.node_id,
                p.request_id,
                p.error_code,
                p.message,
            )
            .await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "srv_disconnect" => {
            let p: SrvDisconnectParams = parse_params(params)?;
            host::srv_disconnect(p.node_id, p.pid, p.connection_id).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "srv_send_frame" => {
            let p: SrvSendFrameParams = parse_params(params)?;
            let frame = match (p.frame, binary) {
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
            Ok(Some(HostDispatchResponse::empty()))
        }
        "srv_call" | "srv_call_with_handles" => {
            let p: SrvCallParams = parse_params(params)?;
            let payload = binary.or(p.binary_payload);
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
            Ok(Some(HostDispatchResponse::json_with_binary(
                json!({
                    "resultJson": out.result_json,
                    "binaryKey": bin_key,
                    "pendingApproval": out.pending_approval,
                }),
                bin_bytes,
            )?))
        }
        "srv_set_contract_binding_by_host" => {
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
            Ok(Some(HostDispatchResponse::empty()))
        }
        _ => Ok(None),
    }
}

async fn dispatch_fs_and_shell(
    command: &str,
    params: Value,
    binary: Option<Vec<u8>>,
) -> Result<Option<HostDispatchResponse>, ClientError> {
    match command {
        "fs_stat" => {
            let p: FsPathParams = parse_params(params)?;
            let out = host::fs_stat(p.node_id, p.pid, p.path).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "fs_readdir" => {
            let p: FsPathParams = parse_params(params)?;
            let out = host::fs_readdir(p.node_id, p.pid, p.path).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "fs_read" => {
            let p: FsPathParams = parse_params(params)?;
            let bytes = host::fs_read(p.node_id, p.pid, p.path).await?;
            Ok(Some(HostDispatchResponse::json_with_binary(
                json!({ "size": bytes.len() }),
                Some(bytes),
            )?))
        }
        "fs_write" => {
            let p: FsWriteParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.data, "data")?;
            host::fs_write(p.node_id, p.pid, p.path, bytes).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "fs_write_with_policy" => {
            let p: FsWritePolicyParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.data, "data")?;
            host::fs_write_with_policy(p.node_id, p.pid, p.path, bytes, p.write_policy).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "fs_mkdir" => {
            let p: FsMkdirParams = parse_params(params)?;
            host::fs_mkdir(p.node_id, p.pid, p.path, p.write_policy).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "fs_remove" => {
            let p: FsPathParams = parse_params(params)?;
            host::fs_remove(p.node_id, p.pid, p.path).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "fs_rename" => {
            let p: FsRenameParams = parse_params(params)?;
            host::fs_rename(p.node_id, p.pid, p.from, p.to).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "fs_open" => {
            let p: FsOpenParams = parse_params(params)?;
            let out = host::fs_open(p.node_id, p.pid, p.path, p.writable).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "fs_read_range" => {
            let p: FsReadRangeParams = parse_params(params)?;
            let chunk = host::fs_read_range(p.node_id, p.pid, p.handle_id, p.offset, p.len).await?;
            Ok(Some(HostDispatchResponse::json_with_binary(
                json!({
                    "totalSize": chunk.total_size,
                    "eof": chunk.eof,
                }),
                Some(chunk.data),
            )?))
        }
        "fs_close" => {
            let p: FsCloseParams = parse_params(params)?;
            host::fs_close(p.node_id, p.pid, p.handle_id).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "fs_watch" => {
            let p: FsWatchParams = parse_params(params)?;
            let out = host::fs_watch(p.node_id, p.pid, p.path, p.recursive).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "fs_unwatch" => {
            let p: FsUnwatchParams = parse_params(params)?;
            let unwatched = host::fs_unwatch(p.node_id, p.pid, p.watch_id).await?;
            Ok(Some(HostDispatchResponse::json(
                json!({ "unwatched": unwatched }),
            )?))
        }
        "fs_write_cas" => {
            let p: FsWriteCasParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.data, "data")?;
            let out =
                host::fs_write_cas(p.node_id, p.pid, p.path, bytes, p.expected_version_hex).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "fs_begin_write" => {
            let p: FsBeginWriteParams = parse_params(params)?;
            let out = host::fs_begin_write(
                p.node_id,
                p.pid,
                p.path,
                p.expected_version_hex,
                p.total_size,
            )
            .await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "fs_write_chunk" => {
            let p: FsWriteChunkParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.data, "data")?;
            let out = host::fs_write_chunk(p.node_id, p.pid, p.session_id, p.offset, bytes).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "fs_commit_write" => {
            let p: FsSessionParams = parse_params(params)?;
            let out = host::fs_commit_write(p.node_id, p.pid, p.session_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "fs_abort_write" => {
            let p: FsSessionParams = parse_params(params)?;
            host::fs_abort_write(p.node_id, p.pid, p.session_id).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "fs_read_tips" => {
            let p: FsPathParams = parse_params(params)?;
            let out = host::fs_read_tips(p.node_id, p.pid, p.path).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "fs_read_version" => {
            let p: FsReadVersionParams = parse_params(params)?;
            let bytes = host::fs_read_version(p.node_id, p.pid, p.path, p.version_hex).await?;
            Ok(Some(HostDispatchResponse::json_with_binary(
                json!({ "size": bytes.len() }),
                Some(bytes),
            )?))
        }
        "fs_merge_write" => {
            let p: FsMergeWriteParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.data, "data")?;
            let out = host::fs_merge_write(p.node_id, p.pid, p.path, p.parent_version_hexes, bytes)
                .await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "fs_file_history" => {
            let p: FsPathParams = parse_params(params)?;
            let out = host::fs_file_history(p.node_id, p.pid, p.path).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "fs_create_log" => {
            let p: FsCreateLogParams = parse_params(params)?;
            host::fs_create_log(p.node_id, p.pid, p.path, p.flags, p.write_policy).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "host_space_fs_stat" => {
            let p: HostSpaceFsPathParams = parse_params(params)?;
            let out = host::host_space_fs_stat(p.node_id, p.target, p.path).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "host_space_fs_readdir" => {
            let p: HostSpaceFsPathParams = parse_params(params)?;
            let out = host::host_space_fs_readdir(p.node_id, p.target, p.path).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "host_space_fs_read" => {
            let p: HostSpaceFsPathParams = parse_params(params)?;
            let bytes = host::host_space_fs_read(p.node_id, p.target, p.path).await?;
            Ok(Some(HostDispatchResponse::json_with_binary(
                json!({ "size": bytes.len() }),
                Some(bytes),
            )?))
        }
        "host_space_fs_write" => {
            let p: HostSpaceFsWriteParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.data, "data")?;
            host::host_space_fs_write(p.node_id, p.target, p.path, bytes, p.write_policy).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "host_space_fs_mkdir" => {
            let p: HostSpaceFsMkdirParams = parse_params(params)?;
            host::host_space_fs_mkdir(p.node_id, p.target, p.path, p.write_policy).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "host_space_fs_remove" => {
            let p: HostSpaceFsPathParams = parse_params(params)?;
            host::host_space_fs_remove(p.node_id, p.target, p.path).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "host_space_fs_create_log" => {
            let p: HostSpaceFsCreateLogParams = parse_params(params)?;
            host::host_space_fs_create_log(p.node_id, p.target, p.path, p.flags, p.write_policy)
                .await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "host_space_fs_append_log" => {
            let p: HostSpaceFsAppendLogParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.body, "body")?;
            let out = host::host_space_fs_append_log(p.node_id, p.target, p.path, bytes).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "host_space_fs_mutate_log" => {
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
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "host_space_fs_read_log" => {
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
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "fs_append_log" => {
            let p: FsAppendLogParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.body, "body")?;
            let out = host::fs_append_log(p.node_id, p.pid, p.path, bytes).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "fs_mutate_log" => {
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
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "fs_read_log" => {
            let p: FsReadLogParams = parse_params(params)?;
            let out =
                host::fs_read_log(p.node_id, p.pid, p.path, p.cursor, p.limit, p.direction).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "shell_exec" => {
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
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "shell_pty_open" => {
            let p: ShellPtyOpenParams = parse_params(params)?;
            let out = host::shell_pty_open(p.node_id, p.pid, p.initial_cwd, p.rows, p.cols).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "shell_pty_write" => {
            let p: ShellPtyWriteParams = parse_params(params)?;
            let bytes = take_bytes(binary, p.input, "input")?;
            let out = host::shell_pty_write(p.node_id, p.pid, p.pty_id, bytes).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "shell_pty_resize" => {
            let p: ShellPtyResizeParams = parse_params(params)?;
            host::shell_pty_resize(p.node_id, p.pid, p.pty_id, p.rows, p.cols).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "shell_pty_transcript" => {
            let p: ShellPtyIdParams = parse_params(params)?;
            let out = host::shell_pty_transcript(p.node_id, p.pid, p.pty_id).await?;
            Ok(Some(HostDispatchResponse::json(out)?))
        }
        "shell_pty_close" => {
            let p: ShellPtyIdParams = parse_params(params)?;
            host::shell_pty_close(p.node_id, p.pid, p.pty_id).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        "shell_reset" => {
            let p: NodePidParams = parse_params(params)?;
            host::shell_reset(p.node_id, p.pid).await?;
            Ok(Some(HostDispatchResponse::empty()))
        }
        _ => Ok(None),
    }
}

/// Dispatches any trusted host command directly into `space-os` without intermediate DTO layers.
pub async fn dispatch_host_command(
    command: &str,
    params: Value,
    binary: Option<Vec<u8>>,
) -> Result<HostDispatchResponse, ClientError> {
    if let Some(resp) = Box::pin(dispatch_accounts_and_node(command, params.clone())).await? {
        return Ok(resp);
    }
    if let Some(resp) = Box::pin(dispatch_identity_and_spaces(
        command,
        params.clone(),
        binary.clone(),
    ))
    .await?
    {
        return Ok(resp);
    }
    if let Some(resp) = Box::pin(dispatch_process_and_srv(
        command,
        params.clone(),
        binary.clone(),
    ))
    .await?
    {
        return Ok(resp);
    }
    if let Some(resp) = Box::pin(dispatch_fs_and_shell(command, params, binary)).await? {
        return Ok(resp);
    }
    Err(ClientError::not_found(format!(
        "unknown host command '{command}'"
    )))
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
}
