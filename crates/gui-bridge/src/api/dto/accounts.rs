use space_os::runtime_services::model;

use super::common::{ClientErrorDto, NodeIdentityStateDto};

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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeviceStatusDto {
    ManagementHost,
    Active,
    Retired,
}

impl From<model::DeviceStatusKind> for DeviceStatusDto {
    fn from(v: model::DeviceStatusKind) -> Self {
        match v {
            model::DeviceStatusKind::ManagementHost => Self::ManagementHost,
            model::DeviceStatusKind::Active => Self::Active,
            model::DeviceStatusKind::Retired => Self::Retired,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeviceInfoDto {
    pub device_hex: String,
    pub endpoint_hex: String,
    pub is_local: bool,
    pub status: DeviceStatusDto,
}

impl From<model::DeviceInfo> for DeviceInfoDto {
    fn from(v: model::DeviceInfo) -> Self {
        Self {
            device_hex: v.device_hex,
            endpoint_hex: v.endpoint_hex,
            is_local: v.is_local,
            status: v.status.into(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManagementActionResultDto {
    pub control_hex: String,
}

impl From<model::ManagementActionResult> for ManagementActionResultDto {
    fn from(v: model::ManagementActionResult) -> Self {
        Self {
            control_hex: v.control_hex,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeInitDto {
    pub store_hex: String,
    pub user_hex: String,
    pub device_hex: String,
    pub endpoint_hex: String,
    pub display_name: Option<String>,
}

impl From<model::NodeInit> for NodeInitDto {
    fn from(v: model::NodeInit) -> Self {
        Self {
            store_hex: v.store_hex,
            user_hex: v.user_hex,
            device_hex: v.device_hex,
            endpoint_hex: v.endpoint_hex,
            display_name: v.display_name,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NodeStatusDto {
    pub node_id: u64,
    pub store_hex: String,
    pub identity_state: NodeIdentityStateDto,
    pub user_hex: Option<String>,
    pub device_hex: Option<String>,
    pub endpoint_hex: String,
    pub addrs: Vec<String>,
}

impl From<model::NodeStatus> for NodeStatusDto {
    fn from(v: model::NodeStatus) -> Self {
        let (identity_state, user_hex, device_hex) = match v.identity {
            model::NodeIdentityState::Uninitialized => {
                (NodeIdentityStateDto::Uninitialized, None, None)
            }
            model::NodeIdentityState::Locked => (NodeIdentityStateDto::Locked, None, None),
            model::NodeIdentityState::Unlocked {
                user_hex,
                device_hex,
            } => (
                NodeIdentityStateDto::Unlocked,
                Some(user_hex),
                Some(device_hex),
            ),
        };
        Self {
            node_id: v.node_id,
            store_hex: v.store_hex,
            identity_state,
            user_hex,
            device_hex,
            endpoint_hex: v.endpoint_hex,
            addrs: v.addrs,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountIdentityDto {
    pub user_hex: String,
    pub device_hex: String,
}

impl From<model::AccountIdentityInfo> for AccountIdentityDto {
    fn from(v: model::AccountIdentityInfo) -> Self {
        Self {
            user_hex: v.user_hex,
            device_hex: v.device_hex,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AccountNodeStateKindDto {
    Closed,
    Open,
    Failed,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AccountSessionDto {
    pub account_id: String,
    pub label: Option<String>,
    pub identity: Option<AccountIdentityDto>,
    pub node_state: AccountNodeStateKindDto,
    pub node_id: Option<u64>,
    pub open_error: Option<ClientErrorDto>,
    pub created_at_ms: u64,
}

impl From<model::AccountSessionInfo> for AccountSessionDto {
    fn from(v: model::AccountSessionInfo) -> Self {
        let (node_state, node_id, open_error) = match v.node_state {
            model::AccountNodeState::Closed => (AccountNodeStateKindDto::Closed, None, None),
            model::AccountNodeState::Open { node_id } => {
                (AccountNodeStateKindDto::Open, Some(node_id), None)
            }
            model::AccountNodeState::Failed { error } => {
                (AccountNodeStateKindDto::Failed, None, Some(error.into()))
            }
        };
        Self {
            account_id: v.account_id,
            label: v.label,
            identity: v.identity.map(Into::into),
            node_state,
            node_id,
            open_error,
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
pub enum ClientUiScaleModeDto {
    #[default]
    Auto,
    Manual,
}

impl From<model::ClientUiScaleMode> for ClientUiScaleModeDto {
    fn from(v: model::ClientUiScaleMode) -> Self {
        match v {
            model::ClientUiScaleMode::Auto => Self::Auto,
            model::ClientUiScaleMode::Manual => Self::Manual,
        }
    }
}

impl From<ClientUiScaleModeDto> for model::ClientUiScaleMode {
    fn from(v: ClientUiScaleModeDto) -> Self {
        match v {
            ClientUiScaleModeDto::Auto => Self::Auto,
            ClientUiScaleModeDto::Manual => Self::Manual,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WallpaperFitDto {
    #[default]
    Cover,
    Contain,
    Center,
}

impl From<model::WallpaperFit> for WallpaperFitDto {
    fn from(v: model::WallpaperFit) -> Self {
        match v {
            model::WallpaperFit::Cover => Self::Cover,
            model::WallpaperFit::Contain => Self::Contain,
            model::WallpaperFit::Center => Self::Center,
        }
    }
}

impl From<WallpaperFitDto> for model::WallpaperFit {
    fn from(v: WallpaperFitDto) -> Self {
        match v {
            WallpaperFitDto::Cover => Self::Cover,
            WallpaperFitDto::Contain => Self::Contain,
            WallpaperFitDto::Center => Self::Center,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostAssetMediaKindDto {
    Image,
    Video,
}

impl From<model::HostAssetMediaKind> for HostAssetMediaKindDto {
    fn from(v: model::HostAssetMediaKind) -> Self {
        match v {
            model::HostAssetMediaKind::Image => Self::Image,
            model::HostAssetMediaKind::Video => Self::Video,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostAssetSourceInfoDto {
    pub slot: String,
    pub file_name: String,
    pub mime: String,
    pub kind: HostAssetMediaKindDto,
    pub size_bytes: u64,
    pub source_pin: String,
}

impl From<model::HostAssetSourceInfo> for HostAssetSourceInfoDto {
    fn from(v: model::HostAssetSourceInfo) -> Self {
        Self {
            slot: v.slot,
            file_name: v.file_name,
            mime: v.mime,
            kind: v.kind.into(),
            size_bytes: v.size_bytes,
            source_pin: v.source_pin,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HostAssetInfoDto {
    pub slot: String,
    pub revision: u64,
    pub file_name: String,
    pub mime: String,
    pub kind: HostAssetMediaKindDto,
    pub size_bytes: u64,
}

impl From<model::HostAssetInfo> for HostAssetInfoDto {
    fn from(v: model::HostAssetInfo) -> Self {
        Self {
            slot: v.slot,
            revision: v.revision,
            file_name: v.file_name,
            mime: v.mime,
            kind: v.kind.into(),
            size_bytes: v.size_bytes,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientPreferencesDto {
    pub theme_mode: ClientThemeModeDto,
    pub locale: ClientLocaleDto,
    pub ui_scale_mode: ClientUiScaleModeDto,
    pub ui_scale_pct: u16,
    pub dock_opacity_pct: u8,
    pub dock_blur_px: u8,
    pub window_opacity_pct: u8,
    pub window_blur_px: u8,
    pub wallpaper_fit: WallpaperFitDto,
    pub wallpaper_dim_pct: u8,
}

impl Default for ClientPreferencesDto {
    fn default() -> Self {
        Self {
            theme_mode: ClientThemeModeDto::default(),
            locale: ClientLocaleDto::default(),
            ui_scale_mode: ClientUiScaleModeDto::Auto,
            ui_scale_pct: model::DEFAULT_UI_SCALE_PCT,
            dock_opacity_pct: model::DEFAULT_DOCK_OPACITY_PCT,
            dock_blur_px: model::DEFAULT_DOCK_BLUR_PX,
            window_opacity_pct: model::DEFAULT_WINDOW_OPACITY_PCT,
            window_blur_px: model::DEFAULT_WINDOW_BLUR_PX,
            wallpaper_fit: WallpaperFitDto::default(),
            wallpaper_dim_pct: model::DEFAULT_WALLPAPER_DIM_PCT,
        }
    }
}

impl From<model::ClientPreferences> for ClientPreferencesDto {
    fn from(v: model::ClientPreferences) -> Self {
        Self {
            theme_mode: v.theme_mode.into(),
            locale: v.locale.into(),
            ui_scale_mode: v.ui_scale_mode.into(),
            ui_scale_pct: v.ui_scale_pct.get(),
            dock_opacity_pct: v.dock_opacity_pct.get(),
            dock_blur_px: v.dock_blur_px.get(),
            window_opacity_pct: v.window_opacity_pct.get(),
            window_blur_px: v.window_blur_px.get(),
            wallpaper_fit: v.wallpaper_fit.into(),
            wallpaper_dim_pct: v.wallpaper_dim_pct.get(),
        }
    }
}

impl TryFrom<ClientPreferencesDto> for model::ClientPreferences {
    type Error = space_os::runtime_services::ClientError;

    fn try_from(v: ClientPreferencesDto) -> Result<Self, Self::Error> {
        Ok(Self {
            theme_mode: v.theme_mode.into(),
            locale: v.locale.into(),
            ui_scale_mode: v.ui_scale_mode.into(),
            ui_scale_pct: model::UiScalePct::try_new(v.ui_scale_pct, "ui_scale_pct")?,
            dock_opacity_pct: model::DockOpacityPct::try_new(
                v.dock_opacity_pct,
                "dock_opacity_pct",
            )?,
            dock_blur_px: model::DockBlurPx::try_new(v.dock_blur_px, "dock_blur_px")?,
            window_opacity_pct: model::WindowOpacityPct::try_new(
                v.window_opacity_pct,
                "window_opacity_pct",
            )?,
            window_blur_px: model::WindowBlurPx::try_new(v.window_blur_px, "window_blur_px")?,
            wallpaper_fit: v.wallpaper_fit.into(),
            wallpaper_dim_pct: model::WallpaperDimPct::try_new(
                v.wallpaper_dim_pct,
                "wallpaper_dim_pct",
            )?,
        })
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
