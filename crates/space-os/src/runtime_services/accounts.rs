use std::collections::{BTreeMap, BTreeSet};
#[cfg(not(target_arch = "wasm32"))]
use std::ffi::OsStr;
#[cfg(not(target_arch = "wasm32"))]
use std::fs::{File, OpenOptions};
use std::future::Future;
#[cfg(not(target_arch = "wasm32"))]
use std::io::{Read, Write};
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};

use peer_fabric::{
    DecodeError, Decoder, DeviceId, DeviceRef, Encoder, EnrolleePairingPhase, NodeIdentityStatus,
    SchemaVersion, UserId, WireValue,
};
use unicode_normalization::UnicodeNormalization;
use web_time::{SystemTime, UNIX_EPOCH};

use super::driver::platform_driver;
use super::error::{ClientError, ClientErrorCode};
use super::host;
use super::model::{
    AccountIdentityInfo, AccountNodeState, AccountSessionInfo, AccountsWorkspace, ClientLocale,
    ClientPreferences, ClientThemeMode, ClientUiScaleMode, MAX_DOCK_BLUR_PX, MAX_DOCK_OPACITY_PCT,
    MAX_UI_SCALE_PCT, MAX_WALLPAPER_DIM_PCT, MAX_WINDOW_BLUR_PX, MAX_WINDOW_OPACITY_PCT,
    MIN_DOCK_OPACITY_PCT, MIN_UI_SCALE_PCT, MIN_WINDOW_OPACITY_PCT, WallpaperFit,
};

const ACCOUNT_ID_BYTES: usize = 16;
const SUBJECT_ID_BYTES: usize = 32;
#[cfg(not(target_arch = "wasm32"))]
const REGISTRY_FILE_NAME: &str = "accounts.cbor";
#[cfg(not(target_arch = "wasm32"))]
const REGISTRY_LOCK_NAME: &str = ".accounts-v1.lock";
#[cfg(not(target_arch = "wasm32"))]
const ACCOUNTS_DIR_NAME: &str = "accounts";

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AccountBinding {
    pub root_dir: String,
    pub root_key: String,
    pub account_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AccountRegistryRecord {
    account_id: String,
    label: Option<String>,
    subject: Option<DeviceRef>,
    created_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AccountRegistryV1 {
    active_account_id: String,
    accounts: Vec<AccountRegistryRecord>,
    preferences: ClientPreferences,
}

fn encode_opt_text(encoder: &mut Encoder, value: Option<&str>) {
    match value {
        Some(text) => {
            encoder.array(1);
            encoder.text(text);
        }
        None => {
            encoder.array(0);
        }
    }
}

fn decode_opt_text(
    decoder: &mut Decoder<'_>,
    max_len: usize,
) -> Result<Option<String>, DecodeError> {
    match decoder.bounded_array_len_max(1)? {
        0 => Ok(None),
        1 => Ok(Some(decoder.text(max_len)?)),
        _ => Err(DecodeError::InvalidValue),
    }
}

impl WireValue for ClientThemeMode {
    fn encode(&self, encoder: &mut Encoder) {
        let tag = match self {
            Self::System => 0,
            Self::Light => 1,
            Self::Dark => 2,
        };
        encoder.unsigned(tag);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::System),
            1 => Ok(Self::Light),
            2 => Ok(Self::Dark),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

impl WireValue for ClientLocale {
    fn encode(&self, encoder: &mut Encoder) {
        let tag = match self {
            Self::System => 0,
            Self::EnUs => 1,
            Self::ZhCn => 2,
        };
        encoder.unsigned(tag);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::System),
            1 => Ok(Self::EnUs),
            2 => Ok(Self::ZhCn),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

impl WireValue for ClientUiScaleMode {
    fn encode(&self, encoder: &mut Encoder) {
        let code = match self {
            Self::Auto => 0_u64,
            Self::Manual => 1_u64,
        };
        encoder.unsigned(code);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Auto),
            1 => Ok(Self::Manual),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

impl WireValue for WallpaperFit {
    fn encode(&self, encoder: &mut Encoder) {
        let code = match self {
            Self::Cover => 0_u64,
            Self::Contain => 1_u64,
            Self::Center => 2_u64,
        };
        encoder.unsigned(code);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Cover),
            1 => Ok(Self::Contain),
            2 => Ok(Self::Center),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

impl WireValue for ClientPreferences {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(10);
        self.theme_mode.encode(encoder);
        self.locale.encode(encoder);
        self.ui_scale_mode.encode(encoder);
        encoder.unsigned(u64::from(self.ui_scale_pct));
        encoder.unsigned(u64::from(self.dock_opacity_pct));
        encoder.unsigned(u64::from(self.dock_blur_px));
        encoder.unsigned(u64::from(self.window_opacity_pct));
        encoder.unsigned(u64::from(self.window_blur_px));
        self.wallpaper_fit.encode(encoder);
        encoder.unsigned(u64::from(self.wallpaper_dim_pct));
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(10)?;
        let theme_mode = ClientThemeMode::decode(decoder)?;
        let locale = ClientLocale::decode(decoder)?;
        let ui_scale_mode = ClientUiScaleMode::decode(decoder)?;
        let raw_pct = decoder.unsigned()?;
        let ui_scale_pct = u16::try_from(raw_pct).map_err(|_| DecodeError::InvalidValue)?;
        if !(MIN_UI_SCALE_PCT..=MAX_UI_SCALE_PCT).contains(&ui_scale_pct) {
            return Err(DecodeError::InvalidValue);
        }
        let dock_opacity_pct =
            u8::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        if !(MIN_DOCK_OPACITY_PCT..=MAX_DOCK_OPACITY_PCT).contains(&dock_opacity_pct) {
            return Err(DecodeError::InvalidValue);
        }
        let dock_blur_px =
            u8::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        if dock_blur_px > MAX_DOCK_BLUR_PX {
            return Err(DecodeError::InvalidValue);
        }
        let window_opacity_pct =
            u8::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        if !(MIN_WINDOW_OPACITY_PCT..=MAX_WINDOW_OPACITY_PCT).contains(&window_opacity_pct) {
            return Err(DecodeError::InvalidValue);
        }
        let window_blur_px =
            u8::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        if window_blur_px > MAX_WINDOW_BLUR_PX {
            return Err(DecodeError::InvalidValue);
        }
        let wallpaper_fit = WallpaperFit::decode(decoder)?;
        let wallpaper_dim_pct =
            u8::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        if wallpaper_dim_pct > MAX_WALLPAPER_DIM_PCT {
            return Err(DecodeError::InvalidValue);
        }
        Ok(Self {
            theme_mode,
            locale,
            ui_scale_mode,
            ui_scale_pct,
            dock_opacity_pct,
            dock_blur_px,
            window_opacity_pct,
            window_blur_px,
            wallpaper_fit,
            wallpaper_dim_pct,
        })
    }
}

impl WireValue for AccountRegistryRecord {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        encoder.text(&self.account_id);
        encode_opt_text(encoder, self.label.as_deref());
        let user_hex = self.subject.map(|s| hex::encode(s.user.as_bytes()));
        let device_hex = self.subject.map(|s| hex::encode(s.device.as_bytes()));
        encode_opt_text(encoder, user_hex.as_deref());
        encode_opt_text(encoder, device_hex.as_deref());
        encoder.unsigned(self.created_at_ms);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        let account_id = decoder.text(64)?;
        if !is_valid_lower_hex(&account_id, ACCOUNT_ID_BYTES) {
            return Err(DecodeError::InvalidValue);
        }
        let raw_label = decode_opt_text(decoder, 256)?;
        let label = match normalize_account_label_strict(raw_label.as_deref()) {
            Ok(Some(norm)) if raw_label.as_deref() == Some(norm.as_str()) => Some(norm),
            Ok(None) if raw_label.is_none() => None,
            _ => return Err(DecodeError::InvalidValue),
        };
        let user_hex = decode_opt_text(decoder, 64)?;
        let device_hex = decode_opt_text(decoder, 64)?;
        let subject = match (user_hex, device_hex) {
            (None, None) => None,
            (Some(u), Some(d)) => {
                if !is_valid_lower_hex(&u, SUBJECT_ID_BYTES)
                    || !is_valid_lower_hex(&d, SUBJECT_ID_BYTES)
                {
                    return Err(DecodeError::InvalidValue);
                }
                let u_bytes: [u8; 32] = hex::decode(&u)
                    .map_err(|_| DecodeError::InvalidValue)?
                    .try_into()
                    .map_err(|_| DecodeError::InvalidValue)?;
                let d_bytes: [u8; 32] = hex::decode(&d)
                    .map_err(|_| DecodeError::InvalidValue)?
                    .try_into()
                    .map_err(|_| DecodeError::InvalidValue)?;
                Some(DeviceRef {
                    user: UserId::from_bytes(u_bytes),
                    device: DeviceId::from_bytes(d_bytes),
                })
            }
            _ => return Err(DecodeError::InvalidValue),
        };
        let created_at_ms = decoder.unsigned()?;
        Ok(Self {
            account_id,
            label,
            subject,
            created_at_ms,
        })
    }
}

impl WireValue for AccountRegistryV1 {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        encoder.text(&self.active_account_id);
        encoder.array(self.accounts.len() as u64);
        for record in &self.accounts {
            record.encode(encoder);
        }
        self.preferences.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let active_account_id = decoder.text(64)?;
        if !is_valid_lower_hex(&active_account_id, ACCOUNT_ID_BYTES) {
            return Err(DecodeError::InvalidValue);
        }
        let len = decoder.bounded_array_len_max(256)?;
        if len == 0 {
            return Err(DecodeError::InvalidValue);
        }
        let mut accounts = Vec::new();
        let mut seen_ids = BTreeSet::new();
        let mut seen_users = BTreeSet::new();
        for _ in 0..len {
            let record = AccountRegistryRecord::decode(decoder)?;
            if !seen_ids.insert(record.account_id.clone()) {
                return Err(DecodeError::InvalidValue);
            }
            if let Some(subj) = record.subject
                && !seen_users.insert(subj.user)
            {
                return Err(DecodeError::InvalidValue);
            }
            accounts.push(record);
        }
        if !seen_ids.contains(&active_account_id) {
            return Err(DecodeError::InvalidValue);
        }
        let preferences = ClientPreferences::decode(decoder)?;
        Ok(Self {
            active_account_id,
            accounts,
            preferences,
        })
    }
}

static ROOT_LOCKS: OnceLock<StdMutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();

fn root_locks_map() -> &'static StdMutex<BTreeMap<String, Arc<tokio::sync::Mutex<()>>>> {
    ROOT_LOCKS.get_or_init(|| StdMutex::new(BTreeMap::new()))
}

fn root_async_mutex(root_key: &str) -> Result<Arc<tokio::sync::Mutex<()>>, ClientError> {
    let mut guard = root_locks_map()
        .lock()
        .map_err(|_| ClientError::internal("account root lock registry poisoned"))?;
    Ok(guard
        .entry(root_key.to_owned())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone())
}

async fn with_root_lock<T>(
    root_key: &str,
    op: impl Future<Output = Result<T, ClientError>>,
) -> Result<T, ClientError> {
    let mutex = root_async_mutex(root_key)?;
    let _guard = mutex.lock().await;
    op.await
}

fn is_valid_lower_hex(value: &str, expected_bytes: usize) -> bool {
    value.len() == expected_bytes * 2
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_account_id(account_id: &str) -> Result<(), ClientError> {
    if !is_valid_lower_hex(account_id, ACCOUNT_ID_BYTES) {
        return Err(ClientError::invalid_input(format!(
            "invalid account_id '{account_id}'"
        )));
    }
    Ok(())
}

fn normalize_account_label_strict(raw: Option<&str>) -> Result<Option<String>, ClientError> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let nfc: String = raw.nfc().collect();
    let trimmed = nfc.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err(ClientError::invalid_input(
            "account label cannot contain control characters",
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

pub fn normalize_account_label(raw: Option<String>) -> Result<Option<String>, ClientError> {
    normalize_account_label_strict(raw.as_deref())
}

fn generate_account_id() -> Result<String, ClientError> {
    let mut raw = [0_u8; ACCOUNT_ID_BYTES];
    getrandom::fill(&mut raw).map_err(|_| ClientError::internal("OS entropy unavailable"))?;
    Ok(hex::encode(raw))
}

pub(crate) fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn new_blank_record(label: Option<String>) -> Result<AccountRegistryRecord, ClientError> {
    Ok(AccountRegistryRecord {
        account_id: generate_account_id()?,
        label: normalize_account_label(label)?,
        subject: None,
        created_at_ms: now_epoch_ms(),
    })
}

fn initial_registry() -> Result<AccountRegistryV1, ClientError> {
    let first = new_blank_record(None)?;
    Ok(AccountRegistryV1 {
        active_account_id: first.account_id.clone(),
        accounts: vec![first],
        preferences: ClientPreferences::default(),
    })
}

fn resolve_account_key_file(key_file: Option<&str>, account_id: &str) -> Option<String> {
    key_file
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|base| format!("{base}.{account_id}"))
}

#[cfg(not(target_arch = "wasm32"))]
struct ResolvedRoot {
    dir_str: String,
    key: String,
    path: PathBuf,
}

#[cfg(target_arch = "wasm32")]
struct ResolvedRoot {
    dir_str: String,
    key: String,
}

fn resolve_root(root_dir: &str) -> Result<ResolvedRoot, ClientError> {
    let trimmed = root_dir.trim();
    if trimmed.is_empty() {
        return Err(ClientError::invalid_input("root_dir cannot be empty"));
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let path = PathBuf::from(trimmed);
        std::fs::create_dir_all(&path).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("create workspace root: {e}"),
            )
        })?;
        let key = std::fs::canonicalize(&path)
            .unwrap_or_else(|_| path.clone())
            .to_string_lossy()
            .into_owned();
        Ok(ResolvedRoot {
            dir_str: trimmed.to_owned(),
            key,
            path,
        })
    }
    #[cfg(target_arch = "wasm32")]
    {
        Ok(ResolvedRoot {
            dir_str: trimmed.to_owned(),
            key: trimmed.to_owned(),
        })
    }
}

fn account_binding(root: &ResolvedRoot, account_id: &str) -> AccountBinding {
    AccountBinding {
        root_dir: root.dir_str.clone(),
        root_key: root.key.clone(),
        account_id: account_id.to_owned(),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn account_data_dir_path(root: &Path, account_id: &str) -> PathBuf {
    root.join(ACCOUNTS_DIR_NAME).join(account_id)
}

fn account_data_dir(root: &ResolvedRoot, account_id: &str) -> String {
    #[cfg(not(target_arch = "wasm32"))]
    {
        account_data_dir_path(&root.path, account_id)
            .to_string_lossy()
            .into_owned()
    }
    #[cfg(target_arch = "wasm32")]
    {
        format!("{}:acct:{account_id}", root.key)
    }
}

fn decode_registry_bytes(bytes: &[u8]) -> Result<AccountRegistryV1, ClientError> {
    AccountRegistryV1::from_canonical_bytes(bytes).map_err(|e| {
        ClientError::new(
            ClientErrorCode::StorageCorrupt,
            format!("decode accounts registry: {e:?}"),
        )
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn write_file_atomic(dir: &Path, file_name: &OsStr, bytes: &[u8]) -> Result<(), ClientError> {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|_| ClientError::internal("OS entropy unavailable"))?;
    let tmp_path = dir.join(format!(
        ".{}.{}.tmp",
        file_name.to_string_lossy(),
        hex::encode(rnd)
    ));
    let dst_path = dir.join(file_name);
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| {
                ClientError::new(
                    ClientErrorCode::StorageError,
                    format!("create tmp registry file: {e}"),
                )
            })?
    };
    #[cfg(not(unix))]
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp_path)
        .map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("create tmp registry file: {e}"),
            )
        })?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of failed atomic tmp file"
        )]
        let _ = std::fs::remove_file(&tmp_path);
        return Err(ClientError::new(
            ClientErrorCode::StorageError,
            format!("write registry file: {err}"),
        ));
    }
    drop(file);
    std::fs::rename(&tmp_path, &dst_path).map_err(|e| {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of failed atomic tmp file"
        )]
        let _ = std::fs::remove_file(&tmp_path);
        ClientError::new(
            ClientErrorCode::StorageError,
            format!("rename registry file: {e}"),
        )
    })?;
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort directory fsync after atomic rename"
        )]
        let _ = d.sync_all();
    }
    Ok(())
}

#[cfg(not(target_arch = "wasm32"))]
fn read_native_registry_file(root: &Path) -> Result<Option<AccountRegistryV1>, ClientError> {
    let reg_path = root.join(REGISTRY_FILE_NAME);
    let mut file = match File::open(&reg_path) {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(ClientError::new(
                ClientErrorCode::StorageError,
                format!("open accounts registry: {err}"),
            ));
        }
    };
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|err| {
        ClientError::new(
            ClientErrorCode::StorageError,
            format!("read accounts registry: {err}"),
        )
    })?;
    decode_registry_bytes(&bytes).map(Some)
}

#[cfg(not(target_arch = "wasm32"))]
fn with_native_file_lock<T>(
    root: &Path,
    op: impl FnOnce() -> Result<T, ClientError>,
) -> Result<T, ClientError> {
    std::fs::create_dir_all(root).map_err(|e| {
        ClientError::new(
            ClientErrorCode::StorageError,
            format!("create workspace root: {e}"),
        )
    })?;
    let lock_path = root.join(REGISTRY_LOCK_NAME);
    let lock_file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("open registry lock file: {e}"),
            )
        })?;
    lock_file.lock().map_err(|e| {
        ClientError::new(
            ClientErrorCode::StorageError,
            format!("lock registry lock file: {e}"),
        )
    })?;
    let result = op();
    drop(lock_file);
    result
}

#[cfg(not(target_arch = "wasm32"))]
async fn read_registry(root: &ResolvedRoot) -> Result<Option<AccountRegistryV1>, ClientError> {
    let path = root.path.clone();
    tokio::task::spawn_blocking(move || {
        with_native_file_lock(&path, || read_native_registry_file(&path))
    })
    .await
    .map_err(|e| ClientError::internal(format!("registry read task join error: {e}")))?
}

#[cfg(target_arch = "wasm32")]
async fn read_registry(root: &ResolvedRoot) -> Result<Option<AccountRegistryV1>, ClientError> {
    let bytes = platform_driver()?.read_web_registry(&root.key).await?;
    bytes.map(|b| decode_registry_bytes(&b)).transpose()
}

#[cfg(not(target_arch = "wasm32"))]
async fn update_registry<T, F>(root: &ResolvedRoot, update: F) -> Result<T, ClientError>
where
    T: Send + 'static,
    F: FnOnce(Option<AccountRegistryV1>) -> Result<(Option<AccountRegistryV1>, T), ClientError>
        + Send
        + 'static,
{
    let path = root.path.clone();
    tokio::task::spawn_blocking(move || {
        with_native_file_lock(&path, || {
            let current = read_native_registry_file(&path)?;
            let (next, value) = update(current)?;
            if let Some(next_reg) = next {
                let bytes = next_reg.to_canonical_bytes();
                write_file_atomic(&path, OsStr::new(REGISTRY_FILE_NAME), &bytes)?;
            }
            Ok(value)
        })
    })
    .await
    .map_err(|e| ClientError::internal(format!("registry update task join error: {e}")))?
}

#[cfg(target_arch = "wasm32")]
async fn update_registry<T, F>(root: &ResolvedRoot, update: F) -> Result<T, ClientError>
where
    F: FnOnce(Option<AccountRegistryV1>) -> Result<(Option<AccountRegistryV1>, T), ClientError>,
{
    let driver = platform_driver()?;
    let current_bytes = driver.read_web_registry(&root.key).await?;
    let current = current_bytes
        .map(|b| decode_registry_bytes(&b))
        .transpose()?;
    let (next, value) = update(current)?;
    if let Some(next_reg) = next {
        let bytes = next_reg.to_canonical_bytes();
        driver.write_web_registry(&root.key, &bytes).await?;
    }
    Ok(value)
}

async fn load_or_create_registry(root: &ResolvedRoot) -> Result<AccountRegistryV1, ClientError> {
    update_registry(root, |current| match current {
        Some(existing) => Ok((None, existing)),
        None => {
            let reg = initial_registry()?;
            Ok((Some(reg.clone()), reg))
        }
    })
    .await
}

fn make_session_info(
    record: &AccountRegistryRecord,
    node_state: AccountNodeState,
) -> AccountSessionInfo {
    AccountSessionInfo {
        account_id: record.account_id.clone(),
        label: record.label.clone(),
        identity: record.subject.map(|subj| AccountIdentityInfo {
            user_hex: hex::encode(subj.user.as_bytes()),
            device_hex: hex::encode(subj.device.as_bytes()),
        }),
        node_state,
        created_at_ms: record.created_at_ms,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn native_account_store_exists(root: &Path, account_id: &str) -> bool {
    let dir = account_data_dir_path(root, account_id);
    dir.join("substrate.sqlite3").exists()
}

async fn purge_account_storage(
    root: &ResolvedRoot,
    account_id: &str,
    key_file: Option<&str>,
) -> Result<(), ClientError> {
    let data_dir = account_data_dir(root, account_id);
    let acct_key_file = resolve_account_key_file(key_file, account_id);
    platform_driver()?
        .purge_account_storage(&data_dir, acct_key_file.as_deref())
        .await
}

async fn open_or_reuse_account_node(
    root: &ResolvedRoot,
    record: &mut AccountRegistryRecord,
    key_file: Option<&str>,
    bind_addr: Option<&str>,
    no_relay: bool,
) -> Result<u64, ClientError> {
    let binding = account_binding(root, &record.account_id);
    let node_id = if let Some(existing_id) = host::find_open_node_for_binding(&binding)? {
        existing_id
    } else {
        let data_dir = account_data_dir(root, &record.account_id);
        let acct_key_file = resolve_account_key_file(key_file, &record.account_id);
        host::open_node_with_binding(
            data_dir,
            acct_key_file,
            bind_addr.map(str::to_owned),
            no_relay,
            Some(binding),
        )
        .await?
    };

    if let Some(fabric) = host::get_node_fabric(node_id)? {
        let status = fabric
            .status()
            .await
            .map_err(|e| ClientError::from_fabric("node status", &e))?;
        if let NodeIdentityStatus::Unlocked { user, device } = status.identity {
            let subj = DeviceRef { user, device };
            record.subject = Some(subj);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cache annotation after account record is already updated"
            )]
            let _ = host::mark_recorded_subject(node_id, subj);
        }
    }
    Ok(node_id)
}

async fn close_nodes_for_binding(binding: &AccountBinding) -> Result<(), ClientError> {
    let ids = host::open_nodes_for_binding(binding)?;
    let mut first_error: Option<ClientError> = None;
    for id in ids {
        if let Err(err) = host::close_node(id).await {
            match &mut first_error {
                Some(prev) => {
                    prev.message = format!("{}; {}", prev.message, err.message);
                }
                None => first_error = Some(err),
            }
        }
    }
    match first_error {
        Some(err) => Err(err),
        None => Ok(()),
    }
}

pub async fn open_accounts_workspace(
    root_dir: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
) -> Result<AccountsWorkspace, ClientError> {
    host::run_on_runtime(async move {
        let root = resolve_root(&root_dir)?;
        let root_key = root.key.clone();
        with_root_lock(&root_key, async move {
            let mut reg = load_or_create_registry(&root).await?;
            let initial_reg = reg.clone();

            let mut sessions = Vec::with_capacity(reg.accounts.len());
            let mut pruned_ids = BTreeSet::new();
            let total = reg.accounts.len();

            let mut to_open: Vec<(usize, AccountRegistryRecord, bool)> = Vec::with_capacity(total);
            for idx in 0..total {
                let record = reg.accounts[idx].clone();
                let is_active = record.account_id == reg.active_account_id;
                let base_prune_eligible = !is_active && record.subject.is_none();

                #[cfg(not(target_arch = "wasm32"))]
                if base_prune_eligible
                    && (total - pruned_ids.len()) > 1
                    && host::find_open_node_for_binding(&account_binding(
                        &root,
                        &record.account_id,
                    ))?
                    .is_none()
                    && !native_account_store_exists(&root.path, &record.account_id)
                    && purge_account_storage(&root, &record.account_id, key_file.as_deref())
                        .await
                        .is_ok()
                {
                    pruned_ids.insert(record.account_id.clone());
                    continue;
                }

                to_open.push((idx, record, base_prune_eligible));
            }

            let open_futures = to_open
                .into_iter()
                .map(|(idx, mut record, base_prune_eligible)| {
                    let root = &root;
                    let key_file = key_file.as_deref();
                    let bind_addr = bind_addr.as_deref();
                    async move {
                        let res = open_or_reuse_account_node(
                            root,
                            &mut record,
                            key_file,
                            bind_addr,
                            no_relay,
                        )
                        .await;
                        (idx, record, base_prune_eligible, res)
                    }
                });
            let opened = n0_future::join_all(open_futures).await;

            for (idx, record, base_prune_eligible, res) in opened {
                let can_prune_candidate = base_prune_eligible && (total - pruned_ids.len()) > 1;
                match res {
                    Ok(node_id) => {
                        let is_still_blank_idle = if can_prune_candidate && record.subject.is_none()
                        {
                            if let Some(fabric) = host::get_node_fabric(node_id)? {
                                matches!(fabric.enrollee_pairing_status().await, Ok(None))
                            } else {
                                false
                            }
                        } else {
                            false
                        };

                        if is_still_blank_idle
                            && host::close_node(node_id).await.is_ok()
                            && purge_account_storage(&root, &record.account_id, key_file.as_deref())
                                .await
                                .is_ok()
                        {
                            pruned_ids.insert(record.account_id.clone());
                            continue;
                        }

                        reg.accounts[idx] = record.clone();
                        sessions.push(make_session_info(
                            &record,
                            AccountNodeState::Open { node_id },
                        ));
                    }
                    Err(err) => {
                        reg.accounts[idx] = record.clone();
                        sessions.push(make_session_info(
                            &record,
                            AccountNodeState::Failed { error: err },
                        ));
                    }
                }
            }

            if !pruned_ids.is_empty() {
                reg.accounts.retain(|r| !pruned_ids.contains(&r.account_id));
            }

            if reg != initial_reg {
                let updated = reg.clone();
                update_registry(&root, move |current| {
                    let mut target = match current {
                        Some(mut cur) => {
                            cur.accounts.retain(|r| !pruned_ids.contains(&r.account_id));
                            for rec in &updated.accounts {
                                if let Some(rec_subj) = rec.subject {
                                    let collides = cur.accounts.iter().any(|other| {
                                        other.account_id != rec.account_id
                                            && other
                                                .subject
                                                .is_some_and(|s| s.user == rec_subj.user)
                                    });
                                    if collides {
                                        return Err(ClientError::duplicate_account(format!(
                                            "identity {} is already registered in another account",
                                            hex::encode(rec_subj.user.as_bytes())
                                        )));
                                    }
                                    if let Some(slot) = cur
                                        .accounts
                                        .iter_mut()
                                        .find(|r| r.account_id == rec.account_id)
                                        && slot.subject.is_none()
                                    {
                                        slot.subject = Some(rec_subj);
                                    }
                                }
                            }
                            if !cur
                                .accounts
                                .iter()
                                .any(|r| r.account_id == cur.active_account_id)
                                && let Some(first) = cur.accounts.first()
                            {
                                cur.active_account_id = first.account_id.clone();
                            }
                            cur
                        }
                        None => updated,
                    };
                    if target.accounts.is_empty() {
                        let blank = new_blank_record(None)?;
                        target.active_account_id = blank.account_id.clone();
                        target.accounts.push(blank);
                    }
                    Ok((Some(target), ()))
                })
                .await?;
            }

            Ok(AccountsWorkspace {
                root_dir: root.dir_str,
                active_account_id: reg.active_account_id,
                accounts: sessions,
                preferences: reg.preferences,
            })
        })
        .await
    })
    .await
}

pub async fn create_account_slot(
    root_dir: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
    label: Option<String>,
) -> Result<AccountSessionInfo, ClientError> {
    host::run_on_runtime(async move {
        let root = resolve_root(&root_dir)?;
        let normalized_label = normalize_account_label(label)?;
        let root_key = root.key.clone();
        with_root_lock(&root_key, async move {
            let mut record = update_registry(&root, move |current| {
                let mut reg = match current {
                    Some(existing) => existing,
                    None => initial_registry()?,
                };
                let mut candidate = new_blank_record(normalized_label.clone())?;
                while reg
                    .accounts
                    .iter()
                    .any(|r| r.account_id == candidate.account_id)
                {
                    candidate = new_blank_record(normalized_label.clone())?;
                }
                reg.accounts.push(candidate.clone());
                Ok((Some(reg), candidate))
            })
            .await?;

            match open_or_reuse_account_node(
                &root,
                &mut record,
                key_file.as_deref(),
                bind_addr.as_deref(),
                no_relay,
            )
            .await
            {
                Ok(node_id) => Ok(make_session_info(
                    &record,
                    AccountNodeState::Open { node_id },
                )),
                Err(err) => Ok(make_session_info(
                    &record,
                    AccountNodeState::Failed { error: err },
                )),
            }
        })
        .await
    })
    .await
}

pub async fn reopen_account(
    root_dir: String,
    account_id: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
) -> Result<AccountSessionInfo, ClientError> {
    validate_account_id(&account_id)?;
    host::run_on_runtime(async move {
        let root = resolve_root(&root_dir)?;
        let root_key = root.key.clone();
        with_root_lock(&root_key, async move {
            let reg = read_registry(&root)
                .await?
                .ok_or_else(|| ClientError::not_found("accounts registry not found"))?;
            let mut record = reg
                .accounts
                .into_iter()
                .find(|r| r.account_id == account_id)
                .ok_or_else(|| {
                    ClientError::not_found(format!("unknown account_id '{account_id}'"))
                })?;
            let prev = record.clone();
            match open_or_reuse_account_node(
                &root,
                &mut record,
                key_file.as_deref(),
                bind_addr.as_deref(),
                no_relay,
            )
            .await
            {
                Ok(node_id) => {
                    if record != prev {
                        let rec_id = record.account_id.clone();
                        let subj = record.subject;
                        update_registry(&root, move |current| {
                            let Some(mut cur) = current else {
                                return Ok((None, ()));
                            };
                            if let Some(slot) =
                                cur.accounts.iter_mut().find(|r| r.account_id == rec_id)
                                && slot.subject.is_none()
                                && subj.is_some()
                            {
                                slot.subject = subj;
                                return Ok((Some(cur), ()));
                            }
                            Ok((None, ()))
                        })
                        .await?;
                    }
                    Ok(make_session_info(
                        &record,
                        AccountNodeState::Open { node_id },
                    ))
                }
                Err(err) => Ok(make_session_info(
                    &record,
                    AccountNodeState::Failed { error: err },
                )),
            }
        })
        .await
    })
    .await
}

pub async fn set_active_account(
    root_dir: String,
    account_id: String,
) -> Result<String, ClientError> {
    validate_account_id(&account_id)?;
    host::run_on_runtime(async move {
        let root = resolve_root(&root_dir)?;
        let root_key = root.key.clone();
        with_root_lock(&root_key, async move {
            update_registry(&root, move |current| {
                let mut reg =
                    current.ok_or_else(|| ClientError::not_found("accounts registry not found"))?;
                if !reg.accounts.iter().any(|r| r.account_id == account_id) {
                    return Err(ClientError::not_found(format!(
                        "unknown account_id '{account_id}'"
                    )));
                }
                if reg.active_account_id == account_id {
                    return Ok((None, account_id));
                }
                reg.active_account_id = account_id.clone();
                Ok((Some(reg), account_id))
            })
            .await
        })
        .await
    })
    .await
}

pub async fn rename_account(
    root_dir: String,
    account_id: String,
    label: Option<String>,
) -> Result<Option<String>, ClientError> {
    validate_account_id(&account_id)?;
    let normalized = normalize_account_label(label)?;
    host::run_on_runtime(async move {
        let root = resolve_root(&root_dir)?;
        let root_key = root.key.clone();
        with_root_lock(&root_key, async move {
            update_registry(&root, move |current| {
                let mut reg =
                    current.ok_or_else(|| ClientError::not_found("accounts registry not found"))?;
                let slot = reg
                    .accounts
                    .iter_mut()
                    .find(|r| r.account_id == account_id)
                    .ok_or_else(|| {
                        ClientError::not_found(format!("unknown account_id '{account_id}'"))
                    })?;
                if slot.label == normalized {
                    return Ok((None, normalized));
                }
                slot.label = normalized.clone();
                Ok((Some(reg), normalized))
            })
            .await
        })
        .await
    })
    .await
}

pub async fn remove_account(
    root_dir: String,
    account_id: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
) -> Result<AccountsWorkspace, ClientError> {
    validate_account_id(&account_id)?;
    host::run_on_runtime(async move {
        let root = resolve_root(&root_dir)?;
        let root_key = root.key.clone();
        with_root_lock(&root_key, async move {
            let reg = read_registry(&root)
                .await?
                .ok_or_else(|| ClientError::not_found("accounts registry not found"))?;
            if !reg.accounts.iter().any(|r| r.account_id == account_id) {
                return Err(ClientError::not_found(format!(
                    "unknown account_id '{account_id}'"
                )));
            }

            let binding = account_binding(&root, &account_id);
            close_nodes_for_binding(&binding).await?;
            purge_account_storage(&root, &account_id, key_file.as_deref()).await?;

            let (mut updated_reg, created_replacement_id) =
                update_registry(&root, move |current| {
                    let mut reg = current
                        .ok_or_else(|| ClientError::not_found("accounts registry not found"))?;
                    let prev_len = reg.accounts.len();
                    reg.accounts.retain(|r| r.account_id != account_id);
                    if reg.accounts.len() == prev_len {
                        return Err(ClientError::not_found(format!(
                            "unknown account_id '{account_id}'"
                        )));
                    }
                    let mut created_replacement_id = None;
                    if reg.accounts.is_empty() {
                        let blank = new_blank_record(None)?;
                        let blank_id = blank.account_id.clone();
                        reg.active_account_id = blank_id.clone();
                        reg.accounts.push(blank);
                        created_replacement_id = Some(blank_id);
                    } else if reg.active_account_id == account_id {
                        reg.active_account_id = reg.accounts[0].account_id.clone();
                    }
                    Ok((Some(reg.clone()), (reg, created_replacement_id)))
                })
                .await?;

            let mut sessions = Vec::with_capacity(updated_reg.accounts.len());
            for record in &mut updated_reg.accounts {
                let b = account_binding(&root, &record.account_id);
                if created_replacement_id.as_deref() == Some(record.account_id.as_str()) {
                    match open_or_reuse_account_node(
                        &root,
                        record,
                        key_file.as_deref(),
                        bind_addr.as_deref(),
                        no_relay,
                    )
                    .await
                    {
                        Ok(node_id) => sessions.push(make_session_info(
                            record,
                            AccountNodeState::Open { node_id },
                        )),
                        Err(err) => sessions.push(make_session_info(
                            record,
                            AccountNodeState::Failed { error: err },
                        )),
                    }
                } else {
                    let node_id = host::find_open_node_for_binding(&b)?;
                    if let Some(id) = node_id
                        && let Some(fabric) = host::get_node_fabric(id)?
                        && let Ok(status) = fabric.status().await
                        && let NodeIdentityStatus::Unlocked { user, device } = status.identity
                    {
                        record.subject = Some(DeviceRef { user, device });
                    }
                    let node_state = match node_id {
                        Some(node_id) => AccountNodeState::Open { node_id },
                        None => AccountNodeState::Closed,
                    };
                    sessions.push(make_session_info(record, node_state));
                }
            }

            Ok(AccountsWorkspace {
                root_dir: root.dir_str,
                active_account_id: updated_reg.active_account_id,
                accounts: sessions,
                preferences: updated_reg.preferences,
            })
        })
        .await
    })
    .await
}

pub async fn update_client_preferences(
    root_dir: String,
    preferences: ClientPreferences,
) -> Result<ClientPreferences, ClientError> {
    if !(MIN_UI_SCALE_PCT..=MAX_UI_SCALE_PCT).contains(&preferences.ui_scale_pct) {
        return Err(ClientError::invalid_input(format!(
            "ui_scale_pct must be between {MIN_UI_SCALE_PCT} and {MAX_UI_SCALE_PCT}"
        )));
    }
    if !(MIN_DOCK_OPACITY_PCT..=MAX_DOCK_OPACITY_PCT).contains(&preferences.dock_opacity_pct) {
        return Err(ClientError::invalid_input(format!(
            "dock_opacity_pct must be between {MIN_DOCK_OPACITY_PCT} and {MAX_DOCK_OPACITY_PCT}"
        )));
    }
    if preferences.dock_blur_px > MAX_DOCK_BLUR_PX {
        return Err(ClientError::invalid_input(format!(
            "dock_blur_px must be between 0 and {MAX_DOCK_BLUR_PX}"
        )));
    }
    if !(MIN_WINDOW_OPACITY_PCT..=MAX_WINDOW_OPACITY_PCT).contains(&preferences.window_opacity_pct)
    {
        return Err(ClientError::invalid_input(format!(
            "window_opacity_pct must be between {MIN_WINDOW_OPACITY_PCT} and {MAX_WINDOW_OPACITY_PCT}"
        )));
    }
    if preferences.window_blur_px > MAX_WINDOW_BLUR_PX {
        return Err(ClientError::invalid_input(format!(
            "window_blur_px must be between 0 and {MAX_WINDOW_BLUR_PX}"
        )));
    }
    if preferences.wallpaper_dim_pct > MAX_WALLPAPER_DIM_PCT {
        return Err(ClientError::invalid_input(format!(
            "wallpaper_dim_pct must be between 0 and {MAX_WALLPAPER_DIM_PCT}"
        )));
    }
    host::run_on_runtime(async move {
        let root = resolve_root(&root_dir)?;
        let root_key = root.key.clone();
        with_root_lock(&root_key, async move {
            update_registry(&root, move |current| {
                let mut reg =
                    current.ok_or_else(|| ClientError::not_found("accounts registry not found"))?;
                if reg.preferences == preferences {
                    return Ok((None, preferences));
                }
                reg.preferences = preferences;
                Ok((Some(reg), preferences))
            })
            .await
        })
        .await
    })
    .await
}

pub async fn close_accounts_workspace(root_dir: String) -> Result<(), ClientError> {
    host::run_on_runtime(async move {
        let root = resolve_root(&root_dir)?;
        let root_key = root.key.clone();
        with_root_lock(&root.key, async move {
            let ids = host::open_nodes_for_root(&root_key)?;
            let mut first_error: Option<ClientError> = None;
            for id in ids {
                if let Err(err) = host::close_node(id).await {
                    match &mut first_error {
                        Some(prev) => {
                            prev.message = format!("{}; {}", prev.message, err.message);
                        }
                        None => first_error = Some(err),
                    }
                }
            }
            match first_error {
                Some(err) => Err(err),
                None => Ok(()),
            }
        })
        .await
    })
    .await
}

pub(crate) async fn ensure_no_duplicate_user(
    node_id: u64,
    user: UserId,
) -> Result<(), ClientError> {
    let Some(binding) = host::get_node_binding(node_id)? else {
        return Ok(());
    };
    let target_user_hex = hex::encode(user.as_bytes());
    let root = resolve_root(&binding.root_dir)?;
    if let Some(reg) = read_registry(&root).await? {
        for record in &reg.accounts {
            if record.account_id != binding.account_id
                && record.subject.is_some_and(|s| s.user == user)
            {
                return Err(ClientError::duplicate_account(format!(
                    "identity {target_user_hex} is already registered in account {}",
                    record.account_id
                )));
            }
        }
    }

    let others = host::other_bound_fabrics(&binding)?;
    for (other_binding, fabric) in others {
        if let Ok(status) = fabric.status().await
            && status.user() == Some(user)
        {
            return Err(ClientError::duplicate_account(format!(
                "identity {target_user_hex} is already open in account {}",
                other_binding.account_id
            )));
        }
        if let Ok(Some(pairing)) = fabric.enrollee_pairing_status().await
            && pairing.phase != EnrolleePairingPhase::Rejected
            && pairing.user == user
        {
            return Err(ClientError::duplicate_account(format!(
                "identity {target_user_hex} is already pairing in account {}",
                other_binding.account_id
            )));
        }
    }
    Ok(())
}

pub(crate) async fn record_bound_identity(
    node_id: u64,
    subject: DeviceRef,
) -> Result<(), ClientError> {
    let Some(binding) = host::get_node_binding(node_id)? else {
        return Ok(());
    };
    let user_hex = hex::encode(subject.user.as_bytes());
    let root = resolve_root(&binding.root_dir)?;
    let root_key = root.key.clone();
    with_root_lock(&root_key, async move {
        update_registry(&root, move |current| {
            let mut reg =
                current.ok_or_else(|| ClientError::not_found("accounts registry not found"))?;
            if let Some(conflict) = reg.accounts.iter().find(|r| {
                r.account_id != binding.account_id
                    && r.subject.is_some_and(|s| s.user == subject.user)
            }) {
                return Err(ClientError::duplicate_account(format!(
                    "identity {user_hex} is already registered in account {}",
                    conflict.account_id
                )));
            }
            let slot = reg
                .accounts
                .iter_mut()
                .find(|r| r.account_id == binding.account_id)
                .ok_or_else(|| {
                    ClientError::not_found(format!("unknown account_id '{}'", binding.account_id))
                })?;
            if slot.subject == Some(subject) {
                return Ok((None, ()));
            }
            slot.subject = Some(subject);
            Ok((Some(reg), ()))
        })
        .await
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_cbor_roundtrip_and_strict_validation() {
        let a1 = "0123456789abcdef0123456789abcdef".to_owned();
        let a2 = "fedcba9876543210fedcba9876543210".to_owned();
        let subj1 = DeviceRef {
            user: UserId::from_bytes([0x11_u8; 32]),
            device: DeviceId::from_bytes([0x22_u8; 32]),
        };
        let reg = AccountRegistryV1 {
            active_account_id: a2.clone(),
            accounts: vec![
                AccountRegistryRecord {
                    account_id: a1.clone(),
                    label: Some("Work".to_owned()),
                    subject: Some(subj1),
                    created_at_ms: 1_700_000_000_001,
                },
                AccountRegistryRecord {
                    account_id: a2,
                    label: None,
                    subject: None,
                    created_at_ms: 1_700_000_000_002,
                },
            ],
            preferences: ClientPreferences {
                theme_mode: ClientThemeMode::Dark,
                locale: ClientLocale::ZhCn,
                ui_scale_mode: ClientUiScaleMode::Manual,
                ui_scale_pct: 125,
                dock_opacity_pct: 72,
                dock_blur_px: 24,
                window_opacity_pct: 85,
                window_blur_px: 18,
                wallpaper_fit: WallpaperFit::Contain,
                wallpaper_dim_pct: 15,
            },
        };
        let bytes = reg.to_canonical_bytes();
        let decoded = AccountRegistryV1::from_canonical_bytes(&bytes).expect("decode registry");
        assert_eq!(decoded, reg);

        let mut dup_user = reg;
        dup_user.accounts[1].subject = Some(subj1);
        assert!(AccountRegistryV1::from_canonical_bytes(&dup_user.to_canonical_bytes()).is_err());

        // Malformed wire record with user_hex present and device_hex absent must be rejected on decode.
        let mut enc = Encoder::default();
        enc.array(5);
        enc.text(&a1);
        encode_opt_text(&mut enc, None);
        encode_opt_text(&mut enc, Some(&hex::encode(subj1.user.as_bytes())));
        encode_opt_text(&mut enc, None);
        enc.unsigned(1_700_000_000_001);
        assert!(AccountRegistryRecord::from_canonical_bytes(&enc.into_bytes()).is_err());
    }

    #[test]
    fn label_normalization_nfc_and_control_checks() {
        assert_eq!(normalize_account_label(None).unwrap(), None);
        assert_eq!(
            normalize_account_label(Some("   \t ".to_owned())).unwrap(),
            None
        );
        assert_eq!(
            normalize_account_label(Some("  Cafe\u{0301}  ".to_owned())).unwrap(),
            Some("Caf\u{00e9}".to_owned())
        );
        assert!(normalize_account_label(Some("Bad\nLabel".to_owned())).is_err());
        assert!(normalize_account_label(Some("Zero\x00Byte".to_owned())).is_err());
    }

    #[test]
    fn account_registry_wire_malleability_and_mutation_fuzz() {
        let mut seed: u64 = 0xACC0_0771_2026_1127;
        let mut next_u64 = || {
            seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = seed;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        };

        let check_bijection = |slice: &[u8]| {
            if let Ok(reg) = AccountRegistryV1::from_canonical_bytes(slice) {
                assert_eq!(reg.to_canonical_bytes().as_slice(), slice);
                assert!(
                    reg.accounts
                        .iter()
                        .any(|a| a.account_id == reg.active_account_id)
                );
            }
            if let Ok(rec) = AccountRegistryRecord::from_canonical_bytes(slice) {
                assert_eq!(rec.to_canonical_bytes().as_slice(), slice);
            }
            if let Ok(prefs) = ClientPreferences::from_canonical_bytes(slice) {
                assert_eq!(prefs.to_canonical_bytes().as_slice(), slice);
            }
        };

        let mut buf = [0u8; 96];
        for iter in 0..2_000usize {
            let len = usize::try_from(next_u64() % 97).expect("len");
            for chunk in buf[..len].chunks_mut(8) {
                let b = next_u64().to_le_bytes();
                for (d, s) in chunk.iter_mut().zip(b.iter()) {
                    *d = *s;
                }
            }
            if iter % 2 == 0 && len >= 2 {
                buf[0] = 0x84;
                buf[1] = 0x01;
            }
            check_bijection(&buf[..len]);
        }

        // Mutate a valid encoded AccountRegistryV1 across truncations and bit flips.
        let valid = AccountRegistryV1 {
            active_account_id: "0123456789abcdef0123456789abcdef".to_owned(),
            accounts: vec![AccountRegistryRecord {
                account_id: "0123456789abcdef0123456789abcdef".to_owned(),
                label: Some("Primary".to_owned()),
                subject: Some(DeviceRef {
                    user: UserId::from_bytes([0x11; 32]),
                    device: DeviceId::from_bytes([0x22; 32]),
                }),
                created_at_ms: 1_750_000_000_000,
            }],
            preferences: ClientPreferences::default(),
        };
        let encoded = valid.to_canonical_bytes();
        check_bijection(&encoded);
        for trunc in 0..encoded.len() {
            assert!(AccountRegistryV1::from_canonical_bytes(&encoded[..trunc]).is_err());
        }
        for i in 0..encoded.len() {
            for bit in [0x01u8, 0x80u8] {
                let mut mutated = encoded.clone();
                mutated[i] ^= bit;
                check_bijection(&mutated);
            }
        }
    }
}
