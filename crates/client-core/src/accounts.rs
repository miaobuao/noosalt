use std::collections::{BTreeMap, BTreeSet};
#[cfg(not(target_arch = "wasm32"))]
use std::ffi::OsStr;
#[cfg(not(target_arch = "wasm32"))]
use std::fs::{File, OpenOptions};
use std::future::Future;
#[cfg(not(target_arch = "wasm32"))]
use std::io::Read;
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};

#[cfg(not(target_arch = "wasm32"))]
use local_repository::SqliteRepository;
use peer_workflows::EnrolleePairingPhase;
use protocol_crypto::EntropySource;
use protocol_types::UserId;
use protocol_types::codec::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use replica_kernel::Subject;
#[cfg(not(target_arch = "wasm32"))]
use replica_kernel::repository::{InstallationRepository, RepositoryError};
use unicode_normalization::UnicodeNormalization;

use crate::error::{ClientError, ClientErrorCode};
use crate::host;
#[cfg(not(target_arch = "wasm32"))]
use crate::keyhost::{delete_store_key, write_secret_atomic};
use crate::model::{
    AccountSessionInfo, AccountsWorkspace, ClientLocale, ClientPreferences, ClientThemeMode,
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
    user_hex: Option<String>,
    device_hex: Option<String>,
    created_at_ms: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AccountRegistryV1 {
    active_account_id: String,
    accounts: Vec<AccountRegistryRecord>,
    preferences: ClientPreferences,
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

impl WireValue for ClientPreferences {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(2);
        self.theme_mode.encode(encoder);
        self.locale.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(2)?;
        let theme_mode = ClientThemeMode::decode(decoder)?;
        let locale = ClientLocale::decode(decoder)?;
        Ok(Self { theme_mode, locale })
    }
}

impl WireValue for AccountRegistryRecord {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        encoder.text(&self.account_id);
        match &self.label {
            Some(label) => encoder.text(label),
            None => encoder.null(),
        }
        match &self.user_hex {
            Some(user_hex) => encoder.text(user_hex),
            None => encoder.null(),
        }
        match &self.device_hex {
            Some(device_hex) => encoder.text(device_hex),
            None => encoder.null(),
        }
        encoder.unsigned(self.created_at_ms);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        let account_id = decoder.text()?.to_owned();
        if !is_valid_lower_hex(&account_id, ACCOUNT_ID_BYTES) {
            return Err(DecodeError::InvalidValue);
        }
        let raw_label = decoder.optional_text()?.map(str::to_owned);
        let label = match normalize_account_label_strict(raw_label.as_deref()) {
            Ok(Some(norm)) if raw_label.as_deref() == Some(norm.as_str()) => Some(norm),
            Ok(None) if raw_label.is_none() => None,
            _ => return Err(DecodeError::InvalidValue),
        };
        let user_hex = decoder.optional_text()?.map(str::to_owned);
        let device_hex = decoder.optional_text()?.map(str::to_owned);
        if user_hex.is_some() != device_hex.is_some() {
            return Err(DecodeError::InvalidValue);
        }
        if let Some(ref u) = user_hex
            && !is_valid_lower_hex(u, SUBJECT_ID_BYTES)
        {
            return Err(DecodeError::InvalidValue);
        }
        if let Some(ref d) = device_hex
            && !is_valid_lower_hex(d, SUBJECT_ID_BYTES)
        {
            return Err(DecodeError::InvalidValue);
        }
        let created_at_ms = decoder.unsigned()?;
        Ok(Self {
            account_id,
            label,
            user_hex,
            device_hex,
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
        let active_account_id = decoder.text()?.to_owned();
        if !is_valid_lower_hex(&active_account_id, ACCOUNT_ID_BYTES) {
            return Err(DecodeError::InvalidValue);
        }
        let len = decoder.array_len()?;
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
            if let Some(ref user_hex) = record.user_hex
                && !seen_users.insert(user_hex.clone())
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
    let mut entropy = peer_runtime::OsEntropy::open()
        .map_err(|e| ClientError::internal(format!("open entropy: {e}")))?;
    let mut raw = [0_u8; 32];
    entropy
        .fill_256_bits(&mut raw)
        .map_err(|_| ClientError::internal("OS entropy unavailable"))?;
    Ok(hex::encode(&raw[..ACCOUNT_ID_BYTES]))
}

pub(crate) fn now_epoch_ms() -> u64 {
    #[cfg(not(target_arch = "wasm32"))]
    {
        u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis(),
        )
        .unwrap_or(u64::MAX)
    }
    #[cfg(target_arch = "wasm32")]
    {
        local_repository::wasm::now_epoch_ms()
    }
}

fn new_blank_record(label: Option<String>) -> Result<AccountRegistryRecord, ClientError> {
    Ok(AccountRegistryRecord {
        account_id: generate_account_id()?,
        label: normalize_account_label(label)?,
        user_hex: None,
        device_hex: None,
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
    let bytes = local_repository::wasm::read_web_registry(&root.key)
        .await
        .map_err(|e| ClientError::repository("read accounts registry", e))?;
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
                write_secret_atomic(&path, OsStr::new(REGISTRY_FILE_NAME), &bytes)?;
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
    local_repository::wasm::update_web_registry(&root.key, move |current_bytes| {
        let current = current_bytes
            .map(|b| decode_registry_bytes(&b))
            .transpose()?;
        let (next, value) = update(current)?;
        let next_bytes = next.map(|reg| reg.to_canonical_bytes());
        Ok((next_bytes, value))
    })
    .await
    .map_err(|err| match err {
        local_repository::wasm::WebRegistryUpdateError::Storage(repo_err) => {
            ClientError::repository("update accounts registry", repo_err)
        }
        local_repository::wasm::WebRegistryUpdateError::Inner(client_err) => client_err,
    })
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
    node_id: Option<u64>,
    open_error_code: Option<ClientErrorCode>,
    open_error: Option<String>,
) -> AccountSessionInfo {
    AccountSessionInfo {
        account_id: record.account_id.clone(),
        label: record.label.clone(),
        user_hex: record.user_hex.clone(),
        device_hex: record.device_hex.clone(),
        node_id,
        open_error_code,
        open_error,
        created_at_ms: record.created_at_ms,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn native_account_store_exists(root: &Path, account_id: &str) -> bool {
    account_data_dir_path(root, account_id)
        .join("store.sqlite")
        .exists()
}

#[cfg(not(target_arch = "wasm32"))]
fn purge_native_account_storage(
    root: &Path,
    account_id: &str,
    key_file: Option<&str>,
) -> Result<(), ClientError> {
    let account_dir = account_data_dir_path(root, account_id);
    let db_path = account_dir.join("store.sqlite");
    let store_id = if db_path.exists() {
        match SqliteRepository::discover(&db_path) {
            Ok(inst) => match inst.into_repository().installation_id() {
                Ok(id) => id,
                Err(RepositoryError::Corrupt) => None,
                Err(err) => {
                    return Err(ClientError::repository(
                        "read installation id for account removal",
                        err,
                    ));
                }
            },
            Err(RepositoryError::Corrupt) => None,
            Err(err) => {
                return Err(ClientError::repository(
                    "discover db for account removal",
                    err,
                ));
            }
        }
    } else {
        None
    };
    let account_key_file = resolve_account_key_file(key_file, account_id);
    delete_store_key(
        &account_dir,
        account_key_file.as_deref().map(Path::new),
        store_id,
    )?;
    if account_dir.exists() {
        std::fs::remove_dir_all(&account_dir).map_err(|e| {
            ClientError::new(
                ClientErrorCode::StorageError,
                format!("remove account directory {}: {e}", account_dir.display()),
            )
        })?;
    }
    Ok(())
}

async fn purge_account_storage(
    root: &ResolvedRoot,
    account_id: &str,
    key_file: Option<&str>,
) -> Result<(), ClientError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
        let root_path = root.path.clone();
        let account_id = account_id.to_owned();
        let key_file = key_file.map(str::to_owned);
        tokio::task::spawn_blocking(move || {
            purge_native_account_storage(&root_path, &account_id, key_file.as_deref())
        })
        .await
        .map_err(|e| ClientError::internal(format!("account storage purge task join error: {e}")))?
    }
    #[cfg(target_arch = "wasm32")]
    {
        let _ = key_file;
        let namespace = account_data_dir(root, account_id);
        // Acquire the exclusive Web Lock BEFORE deleting the KeyHost KEK so a live
        // tab cannot lose its encryption key while returning StorageBusy.
        let lease = local_repository::wasm::open_namespace(&namespace)
            .await
            .map_err(host::map_namespace_open_error)?;
        if let Err(err) = platform_keyhost::delete_store_key_host(&namespace)
            .await
            .map_err(|e| ClientError::key_host("delete store key host", &e))
        {
            return host::finish_namespace(lease, Err(err)).await;
        }
        local_repository::wasm::destroy_namespace(lease)
            .await
            .map_err(|e| ClientError::repository("destroy account storage", e))
    }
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

    if let Some(handle) = host::get_node_handle(node_id)? {
        let status = handle
            .status_committed()
            .await
            .map_err(|e| ClientError::from_runtime("node status", &e))?;
        if let Some(subject) = status.subject {
            let user_hex = hex::encode(subject.user.as_bytes());
            let device_hex = hex::encode(subject.device.as_bytes());
            record.user_hex = Some(user_hex);
            record.device_hex = Some(device_hex);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cache annotation after account record is already updated"
            )]
            let _ = host::mark_recorded_subject(node_id, subject);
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

            // Pass 1 (fast sequential pre-pass): prune non-active blank slots
            // that have no open node and no native store on disk while always
            // keeping at least one account.
            let mut to_open: Vec<(usize, AccountRegistryRecord, bool)> = Vec::with_capacity(total);
            for idx in 0..total {
                let record = reg.accounts[idx].clone();
                let is_active = record.account_id == reg.active_account_id;
                let base_prune_eligible = !is_active && record.user_hex.is_none();

                #[cfg(not(target_arch = "wasm32"))]
                if base_prune_eligible
                    && (total - pruned_ids.len()) > 1
                    && host::find_open_node_for_binding(&account_binding(&root, &record.account_id))?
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

            // Pass 2 (concurrent open pass): open or reuse all remaining
            // accounts concurrently across per-account storage namespaces.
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

            // Pass 3 (sequential post-pass in ascending original index order):
            // prune remaining blank idle slots while keeping at least one
            // account, update registry records, and assemble ordered sessions.
            for (idx, record, base_prune_eligible, res) in opened {
                let can_prune_candidate = base_prune_eligible && (total - pruned_ids.len()) > 1;
                match res {
                    Ok(node_id) => {
                        let is_still_blank_idle = if can_prune_candidate && record.user_hex.is_none()
                        {
                            if let Some(handle) = host::get_node_handle(node_id)? {
                                matches!(handle.enrollee_pairing_status_committed().await, Ok(None))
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
                        sessions.push(make_session_info(&record, Some(node_id), None, None));
                    }
                    Err(err) => {
                        reg.accounts[idx] = record.clone();
                        sessions.push(make_session_info(
                            &record,
                            None,
                            Some(err.code),
                            Some(err.message),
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
                                if let Some(ref rec_user) = rec.user_hex {
                                    let collides = cur.accounts.iter().any(|other| {
                                        other.account_id != rec.account_id
                                            && other.user_hex.as_deref() == Some(rec_user.as_str())
                                    });
                                    if collides {
                                        return Err(ClientError::duplicate_account(format!(
                                            "identity {rec_user} is already registered in another account"
                                        )));
                                    }
                                    if let Some(slot) = cur
                                        .accounts
                                        .iter_mut()
                                        .find(|r| r.account_id == rec.account_id)
                                        && slot.user_hex.is_none()
                                    {
                                        slot.user_hex = rec.user_hex.clone();
                                        slot.device_hex = rec.device_hex.clone();
                                    }
                                }
                            }
                            if !cur.accounts.iter().any(|r| r.account_id == cur.active_account_id)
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
                Ok(node_id) => Ok(make_session_info(&record, Some(node_id), None, None)),
                Err(err) => Ok(make_session_info(
                    &record,
                    None,
                    Some(err.code),
                    Some(err.message),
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
                        let u = record.user_hex.clone();
                        let d = record.device_hex.clone();
                        update_registry(&root, move |current| {
                            let Some(mut cur) = current else {
                                return Ok((None, ()));
                            };
                            if let Some(slot) =
                                cur.accounts.iter_mut().find(|r| r.account_id == rec_id)
                                && slot.user_hex.is_none()
                                && u.is_some()
                            {
                                slot.user_hex = u;
                                slot.device_hex = d;
                                return Ok((Some(cur), ()));
                            }
                            Ok((None, ()))
                        })
                        .await?;
                    }
                    Ok(make_session_info(&record, Some(node_id), None, None))
                }
                Err(err) => Ok(make_session_info(
                    &record,
                    None,
                    Some(err.code),
                    Some(err.message),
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
                        Ok(node_id) => {
                            sessions.push(make_session_info(record, Some(node_id), None, None))
                        }
                        Err(err) => sessions.push(make_session_info(
                            record,
                            None,
                            Some(err.code),
                            Some(err.message),
                        )),
                    }
                } else {
                    let node_id = host::find_open_node_for_binding(&b)?;
                    if let Some(id) = node_id
                        && let Some(handle) = host::get_node_handle(id)?
                        && let Ok(status) = handle.status_committed().await
                        && let Some(subj) = status.subject
                    {
                        record.user_hex = Some(hex::encode(subj.user.as_bytes()));
                        record.device_hex = Some(hex::encode(subj.device.as_bytes()));
                    }
                    sessions.push(make_session_info(record, node_id, None, None));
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
                && record.user_hex.as_deref() == Some(target_user_hex.as_str())
            {
                return Err(ClientError::duplicate_account(format!(
                    "identity {target_user_hex} is already registered in account {}",
                    record.account_id
                )));
            }
        }
    }

    let others = host::other_bound_handles(&binding)?;
    for (other_binding, handle) in others {
        if let Ok(status) = handle.status_committed().await
            && let Some(subj) = status.subject
            && subj.user == user
        {
            return Err(ClientError::duplicate_account(format!(
                "identity {target_user_hex} is already open in account {}",
                other_binding.account_id
            )));
        }
        if let Ok(Some(pairing)) = handle.enrollee_pairing_status_committed().await
            && pairing.phase != EnrolleePairingPhase::Rejected
            && pairing.local_subject.user == user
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
    subject: Subject,
) -> Result<(), ClientError> {
    let Some(binding) = host::get_node_binding(node_id)? else {
        return Ok(());
    };
    let user_hex = hex::encode(subject.user.as_bytes());
    let device_hex = hex::encode(subject.device.as_bytes());
    let root = resolve_root(&binding.root_dir)?;
    let root_key = root.key.clone();
    with_root_lock(&root_key, async move {
        update_registry(&root, move |current| {
            let mut reg =
                current.ok_or_else(|| ClientError::not_found("accounts registry not found"))?;
            if let Some(conflict) = reg.accounts.iter().find(|r| {
                r.account_id != binding.account_id
                    && r.user_hex.as_deref() == Some(user_hex.as_str())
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
            if slot.user_hex.as_deref() == Some(user_hex.as_str())
                && slot.device_hex.as_deref() == Some(device_hex.as_str())
            {
                return Ok((None, ()));
            }
            slot.user_hex = Some(user_hex);
            slot.device_hex = Some(device_hex);
            Ok((Some(reg), ()))
        })
        .await
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn registry_cbor_roundtrip_and_strict_validation() {
        let a1 = "0123456789abcdef0123456789abcdef".to_owned();
        let a2 = "fedcba9876543210fedcba9876543210".to_owned();
        let u1 = hex::encode([0x11_u8; 32]);
        let d1 = hex::encode([0x22_u8; 32]);
        let reg = AccountRegistryV1 {
            active_account_id: a2.clone(),
            accounts: vec![
                AccountRegistryRecord {
                    account_id: a1.clone(),
                    label: Some("Work".to_owned()),
                    user_hex: Some(u1.clone()),
                    device_hex: Some(d1.clone()),
                    created_at_ms: 1_700_000_000_001,
                },
                AccountRegistryRecord {
                    account_id: a2.clone(),
                    label: None,
                    user_hex: None,
                    device_hex: None,
                    created_at_ms: 1_700_000_000_002,
                },
            ],
            preferences: ClientPreferences {
                theme_mode: ClientThemeMode::Dark,
                locale: ClientLocale::ZhCn,
            },
        };
        let bytes = reg.to_canonical_bytes();
        let decoded = AccountRegistryV1::from_canonical_bytes(&bytes).expect("decode registry");
        assert_eq!(decoded, reg);

        // Out-of-range ClientThemeMode / ClientLocale tags must be rejected strictly.
        let mut bad_theme_bytes = Encoder::default();
        bad_theme_bytes.array(4);
        SchemaVersion.encode(&mut bad_theme_bytes);
        bad_theme_bytes.text(&a2);
        bad_theme_bytes.array(1);
        reg.accounts[0].encode(&mut bad_theme_bytes);
        bad_theme_bytes.array(2);
        bad_theme_bytes.unsigned(3);
        bad_theme_bytes.unsigned(0);
        assert!(AccountRegistryV1::from_canonical_bytes(&bad_theme_bytes.into_bytes()).is_err());

        let mut bad_locale_bytes = Encoder::default();
        bad_locale_bytes.array(4);
        SchemaVersion.encode(&mut bad_locale_bytes);
        bad_locale_bytes.text(&a2);
        bad_locale_bytes.array(1);
        reg.accounts[0].encode(&mut bad_locale_bytes);
        bad_locale_bytes.array(2);
        bad_locale_bytes.unsigned(1);
        bad_locale_bytes.unsigned(3);
        assert!(AccountRegistryV1::from_canonical_bytes(&bad_locale_bytes.into_bytes()).is_err());

        let mut bad_missing_active = reg.clone();
        bad_missing_active.active_account_id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_owned();
        assert!(
            AccountRegistryV1::from_canonical_bytes(&bad_missing_active.to_canonical_bytes())
                .is_err()
        );

        let mut dup_user = reg.clone();
        dup_user.accounts[1].user_hex = Some(u1);
        dup_user.accounts[1].device_hex = Some(d1);
        assert!(AccountRegistryV1::from_canonical_bytes(&dup_user.to_canonical_bytes()).is_err());

        let mut orphan_user = reg;
        orphan_user.accounts[0].device_hex = None;
        assert!(
            AccountRegistryV1::from_canonical_bytes(&orphan_user.to_canonical_bytes()).is_err()
        );
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn label_normalization_nfc_and_control_checks() {
        assert_eq!(normalize_account_label(None).unwrap(), None);
        assert_eq!(
            normalize_account_label(Some("   \t ".to_owned())).unwrap(),
            None
        );
        // Combining acute accent e\u{0301} -> NFC \u{00e9}.
        assert_eq!(
            normalize_account_label(Some("  Cafe\u{0301}  ".to_owned())).unwrap(),
            Some("Caf\u{00e9}".to_owned())
        );
        assert!(normalize_account_label(Some("Bad\nLabel".to_owned())).is_err());
        assert!(normalize_account_label(Some("Zero\x00Byte".to_owned())).is_err());
    }

    #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
    #[cfg_attr(not(target_arch = "wasm32"), test)]
    fn huge_cbor_accounts_array_header_rejects_without_oom() {
        let mut enc = Encoder::default();
        enc.array(4);
        SchemaVersion.encode(&mut enc);
        enc.text("0123456789abcdef0123456789abcdef");
        enc.array(1_u64 << 40);
        assert!(AccountRegistryV1::from_canonical_bytes(&enc.into_bytes()).is_err());
    }
}
