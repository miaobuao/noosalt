use space_os::runtime_services::model;

use super::common::{ClientErrorCodeDto, LockStateDto};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreparedEncryptedRecoveryCardDto {
    pub preparation_id: String,
    pub user_hex: String,
    pub card_id_hex: String,
    pub card_type: String,
    pub hint: Option<String>,
    pub card_bytes: Vec<u8>,
    pub card_armor: String,
}

impl From<model::PreparedEncryptedRecoveryCard> for PreparedEncryptedRecoveryCardDto {
    fn from(v: model::PreparedEncryptedRecoveryCard) -> Self {
        Self {
            preparation_id: v.preparation_id,
            user_hex: v.user_hex,
            card_id_hex: v.card_id_hex,
            card_type: v.card_type,
            hint: v.hint,
            card_bytes: v.card_bytes,
            card_armor: v.card_armor,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryCardPreviewDto {
    pub card_type: String,
    pub user_hex: String,
    pub hint: Option<String>,
}

impl From<model::RecoveryCardPreview> for RecoveryCardPreviewDto {
    fn from(v: model::RecoveryCardPreview) -> Self {
        Self {
            card_type: v.card_type,
            user_hex: v.user_hex,
            hint: v.hint,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceInfoDto {
    pub device_hex: String,
    pub endpoint_hex: String,
    pub is_local: bool,
    pub is_management_host: bool,
    pub is_retired: bool,
}

impl From<model::DeviceInfo> for DeviceInfoDto {
    fn from(v: model::DeviceInfo) -> Self {
        Self {
            device_hex: v.device_hex,
            endpoint_hex: v.endpoint_hex,
            is_local: v.is_local,
            is_management_host: v.is_management_host,
            is_retired: v.is_retired,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagementActionResultDto {
    pub executed: bool,
    pub control_hex: Option<String>,
    pub operation_hex: Option<String>,
}

impl From<model::ManagementActionResult> for ManagementActionResultDto {
    fn from(v: model::ManagementActionResult) -> Self {
        Self {
            executed: v.executed,
            control_hex: v.control_hex,
            operation_hex: v.operation_hex,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeInitDto {
    pub store_hex: String,
    pub user_hex: String,
    pub device_hex: String,
    pub endpoint_hex: String,
    pub recovery_out: Option<String>,
}

impl From<model::NodeInit> for NodeInitDto {
    fn from(v: model::NodeInit) -> Self {
        Self {
            store_hex: v.store_hex,
            user_hex: v.user_hex,
            device_hex: v.device_hex,
            endpoint_hex: v.endpoint_hex,
            recovery_out: v.recovery_out,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeStatusDto {
    pub node_id: u64,
    pub store_hex: String,
    pub lock_state: LockStateDto,
    pub user_hex: Option<String>,
    pub device_hex: Option<String>,
    pub endpoint_hex: String,
    pub addrs: Vec<String>,
}

impl From<model::NodeStatus> for NodeStatusDto {
    fn from(v: model::NodeStatus) -> Self {
        Self {
            node_id: v.node_id,
            store_hex: v.store_hex,
            lock_state: v.lock_state.into(),
            user_hex: v.user_hex,
            device_hex: v.device_hex,
            endpoint_hex: v.endpoint_hex,
            addrs: v.addrs,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountSessionDto {
    pub account_id: String,
    pub label: Option<String>,
    pub user_hex: Option<String>,
    pub device_hex: Option<String>,
    pub node_id: Option<u64>,
    pub open_error_code: Option<ClientErrorCodeDto>,
    pub open_error: Option<String>,
    pub created_at_ms: u64,
}

impl From<model::AccountSessionInfo> for AccountSessionDto {
    fn from(v: model::AccountSessionInfo) -> Self {
        Self {
            account_id: v.account_id,
            label: v.label,
            user_hex: v.user_hex,
            device_hex: v.device_hex,
            node_id: v.node_id,
            open_error_code: v.open_error_code.map(Into::into),
            open_error: v.open_error,
            created_at_ms: v.created_at_ms,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ClientThemeModeDto {
    #[default]
    System,
    Light,
    Dark,
}

impl From<model::ClientThemeMode> for ClientThemeModeDto {
    fn from(v: model::ClientThemeMode) -> Self {
        match v {
            model::ClientThemeMode::System => Self::System,
            model::ClientThemeMode::Light => Self::Light,
            model::ClientThemeMode::Dark => Self::Dark,
        }
    }
}

impl From<ClientThemeModeDto> for model::ClientThemeMode {
    fn from(v: ClientThemeModeDto) -> Self {
        match v {
            ClientThemeModeDto::System => Self::System,
            ClientThemeModeDto::Light => Self::Light,
            ClientThemeModeDto::Dark => Self::Dark,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ClientLocaleDto {
    #[default]
    System,
    EnUs,
    ZhCn,
}

impl From<model::ClientLocale> for ClientLocaleDto {
    fn from(v: model::ClientLocale) -> Self {
        match v {
            model::ClientLocale::System => Self::System,
            model::ClientLocale::EnUs => Self::EnUs,
            model::ClientLocale::ZhCn => Self::ZhCn,
        }
    }
}

impl From<ClientLocaleDto> for model::ClientLocale {
    fn from(v: ClientLocaleDto) -> Self {
        match v {
            ClientLocaleDto::System => Self::System,
            ClientLocaleDto::EnUs => Self::EnUs,
            ClientLocaleDto::ZhCn => Self::ZhCn,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClientPreferencesDto {
    pub theme_mode: ClientThemeModeDto,
    pub locale: ClientLocaleDto,
}

impl From<model::ClientPreferences> for ClientPreferencesDto {
    fn from(v: model::ClientPreferences) -> Self {
        Self {
            theme_mode: v.theme_mode.into(),
            locale: v.locale.into(),
        }
    }
}

impl From<ClientPreferencesDto> for model::ClientPreferences {
    fn from(v: ClientPreferencesDto) -> Self {
        Self {
            theme_mode: v.theme_mode.into(),
            locale: v.locale.into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountsWorkspaceDto {
    pub root_dir: String,
    pub active_account_id: String,
    pub accounts: Vec<AccountSessionDto>,
    pub preferences: ClientPreferencesDto,
}

impl From<model::AccountsWorkspace> for AccountsWorkspaceDto {
    fn from(v: model::AccountsWorkspace) -> Self {
        Self {
            root_dir: v.root_dir,
            active_account_id: v.active_account_id,
            accounts: v.accounts.into_iter().map(Into::into).collect(),
            preferences: v.preferences.into(),
        }
    }
}
