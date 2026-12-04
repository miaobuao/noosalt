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
    STORAGE_VERSION_V1, SchemaVersion, StorageGateAction, StorageGateError, UserId, WireValue,
    evaluate_numeric_storage_gate,
};
use unicode_normalization::UnicodeNormalization;
use web_time::{SystemTime, UNIX_EPOCH};

use super::driver::platform_driver;
use super::error::{ClientError, ClientErrorCode};
use super::host;
use super::model::{
    AccountIdentityInfo, AccountNodeState, AccountSessionInfo, AccountsWorkspace, ClientLocale,
    ClientPreferences, ClientThemeMode, ClientUiScaleMode, MAX_BLIND_CACHE_MB,
    MAX_CUSTOM_RELAY_URLS, MAX_NETWORK_URL_BYTES, MAX_PUSH_AGENT_ALLOWED_RULES,
    MAX_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT, MAX_PUSH_AGENT_RULE_BYTES,
    MAX_PUSH_VAPID_SUBJECT_BYTES, MAX_SURFACE_PREF_ENTRIES, MAX_SURFACE_PREF_KEY_BYTES,
    MAX_SURFACE_PREF_VALUE_BYTES, MIN_OFFLINE_SYNC_CACHE_MB, MIN_OFFLINE_SYNC_PER_MAILBOX_MB,
    MIN_PER_SOURCE_FILE_CACHE_MB, MIN_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT, NetworkPreferences,
    NetworkPreferencesPatch, PushAgentModeKind, UiScalePct, is_valid_surface_pref_key,
    platform_can_assist_offline_sync,
};

const ACCOUNT_ID_BYTES: usize = 16;
const SUBJECT_ID_BYTES: usize = 32;
#[cfg(not(target_arch = "wasm32"))]
const REGISTRY_FILE_NAME: &str = "accounts.cbor";
#[cfg(not(target_arch = "wasm32"))]
const REGISTRY_LOCK_NAME: &str = ".accounts-v1.lock";
#[cfg(not(target_arch = "wasm32"))]
const ACCOUNTS_DIR_NAME: &str = "accounts";

/// Strongly typed 128-bit local account slot identifier (canonical 32-char lowercase hex on wire).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) struct AccountId([u8; ACCOUNT_ID_BYTES]);

impl AccountId {
    fn parse_lower_hex_strict(raw: &str) -> Result<Self, DecodeError> {
        if !is_valid_lower_hex(raw, ACCOUNT_ID_BYTES) {
            return Err(DecodeError::InvalidValue);
        }
        let decoded = hex::decode(raw).map_err(|_| DecodeError::InvalidValue)?;
        let bytes: [u8; ACCOUNT_ID_BYTES] =
            decoded.try_into().map_err(|_| DecodeError::InvalidValue)?;
        Ok(Self(bytes))
    }

    fn parse_input(raw: &str) -> Result<Self, ClientError> {
        Self::parse_lower_hex_strict(raw)
            .map_err(|_| ClientError::invalid_input(format!("invalid account_id '{raw}'")))
    }

    fn generate() -> Result<Self, ClientError> {
        let mut raw = [0_u8; ACCOUNT_ID_BYTES];
        getrandom::fill(&mut raw).map_err(|_| ClientError::internal("OS entropy unavailable"))?;
        Ok(Self(raw))
    }

    fn to_hex(self) -> String {
        hex::encode(self.0)
    }
}

impl std::fmt::Display for AccountId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_hex())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct AccountBinding {
    pub root_dir: String,
    pub root_key: String,
    pub account_id: AccountId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AccountRegistryRecord {
    account_id: AccountId,
    label: Option<String>,
    subject: Option<DeviceRef>,
    created_at_ms: u64,
}

/// Invariant-preserving account registry (`version = 1`):
/// - `accounts` is always non-empty with unique `AccountId`s and unique bound `UserId`s.
/// - `active_index` is always a valid index into `accounts`, making empty registries or
///   dangling `active_account_id` pointers unrepresentable by construction.
#[derive(Clone, Debug, Eq, PartialEq)]
struct AccountRegistryV1 {
    active_index: usize,
    accounts: Vec<AccountRegistryRecord>,
    preferences: ClientPreferences,
}

impl AccountRegistryV1 {
    fn single(first: AccountRegistryRecord, preferences: ClientPreferences) -> Self {
        Self {
            active_index: 0,
            accounts: vec![first],
            preferences,
        }
    }

    fn from_parts(
        active_account_id: AccountId,
        accounts: Vec<AccountRegistryRecord>,
        preferences: ClientPreferences,
    ) -> Result<Self, DecodeError> {
        if accounts.is_empty() {
            return Err(DecodeError::InvalidValue);
        }
        let mut seen_ids = BTreeSet::new();
        let mut seen_users = BTreeSet::new();
        let mut active_index = None;
        for (idx, record) in accounts.iter().enumerate() {
            if !seen_ids.insert(record.account_id) {
                return Err(DecodeError::InvalidValue);
            }
            if let Some(subj) = record.subject
                && !seen_users.insert(subj.user)
            {
                return Err(DecodeError::InvalidValue);
            }
            if record.account_id == active_account_id {
                active_index = Some(idx);
            }
        }
        let active_index = active_index.ok_or(DecodeError::InvalidValue)?;
        Ok(Self {
            active_index,
            accounts,
            preferences,
        })
    }

    fn active_account_id(&self) -> AccountId {
        self.accounts[self.active_index].account_id
    }

    fn accounts(&self) -> &[AccountRegistryRecord] {
        &self.accounts
    }

    fn preferences(&self) -> ClientPreferences {
        let mut prefs = self.preferences.clone();
        prefs.network = prefs.network.normalized_for_current_platform();
        prefs
    }

    fn set_preferences(&mut self, preferences: ClientPreferences) -> bool {
        if self.preferences == preferences {
            return false;
        }
        self.preferences = preferences;
        true
    }

    fn find(&self, id: AccountId) -> Option<&AccountRegistryRecord> {
        self.accounts.iter().find(|r| r.account_id == id)
    }

    fn contains(&self, id: AccountId) -> bool {
        self.find(id).is_some()
    }

    fn set_active(&mut self, id: AccountId) -> Result<bool, ClientError> {
        let Some(idx) = self.accounts.iter().position(|r| r.account_id == id) else {
            return Err(ClientError::not_found(format!("unknown account_id '{id}'")));
        };
        if self.active_index == idx {
            return Ok(false);
        }
        self.active_index = idx;
        Ok(true)
    }

    fn set_label(&mut self, id: AccountId, label: Option<String>) -> Result<bool, ClientError> {
        let Some(slot) = self.accounts.iter_mut().find(|r| r.account_id == id) else {
            return Err(ClientError::not_found(format!("unknown account_id '{id}'")));
        };
        if slot.label == label {
            return Ok(false);
        }
        slot.label = label;
        Ok(true)
    }

    fn set_subject(
        &mut self,
        id: AccountId,
        subject: DeviceRef,
        only_if_none: bool,
    ) -> Result<bool, ClientError> {
        if let Some(conflict) = self
            .accounts
            .iter()
            .find(|r| r.account_id != id && r.subject.is_some_and(|s| s.user == subject.user))
        {
            return Err(ClientError::duplicate_account(format!(
                "identity {} is already registered in account {}",
                hex::encode(subject.user.as_bytes()),
                conflict.account_id
            )));
        }
        let Some(slot) = self.accounts.iter_mut().find(|r| r.account_id == id) else {
            return Err(ClientError::not_found(format!("unknown account_id '{id}'")));
        };
        if only_if_none && slot.subject.is_some() {
            return Ok(false);
        }
        if slot.subject == Some(subject) {
            return Ok(false);
        }
        slot.subject = Some(subject);
        Ok(true)
    }

    fn push_unique_blank(
        &mut self,
        label: Option<String>,
    ) -> Result<AccountRegistryRecord, ClientError> {
        let mut candidate = new_blank_record(label.clone())?;
        while self.contains(candidate.account_id) {
            candidate = new_blank_record(label.clone())?;
        }
        self.accounts.push(candidate.clone());
        Ok(candidate)
    }

    fn prune_ids_or_seed_blank(
        &mut self,
        pruned_ids: &BTreeSet<AccountId>,
    ) -> Result<Option<AccountId>, ClientError> {
        let prev_active = self.active_account_id();
        self.accounts
            .retain(|r| !pruned_ids.contains(&r.account_id));
        if self.accounts.is_empty() {
            let blank = new_blank_record(None)?;
            let blank_id = blank.account_id;
            self.accounts.push(blank);
            self.active_index = 0;
            return Ok(Some(blank_id));
        }
        self.active_index = self
            .accounts
            .iter()
            .position(|r| r.account_id == prev_active)
            .unwrap_or(0);
        Ok(None)
    }

    fn remove_or_seed_blank(&mut self, id: AccountId) -> Result<Option<AccountId>, ClientError> {
        let prev_active = self.active_account_id();
        let prev_len = self.accounts.len();
        self.accounts.retain(|r| r.account_id != id);
        if self.accounts.len() == prev_len {
            return Err(ClientError::not_found(format!("unknown account_id '{id}'")));
        }
        if self.accounts.is_empty() {
            let blank = new_blank_record(None)?;
            let blank_id = blank.account_id;
            self.accounts.push(blank);
            self.active_index = 0;
            return Ok(Some(blank_id));
        }
        self.active_index = self
            .accounts
            .iter()
            .position(|r| r.account_id == prev_active)
            .unwrap_or(0);
        Ok(None)
    }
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

fn is_valid_relay_url_str(raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > MAX_NETWORK_URL_BYTES
        || raw.trim() != raw
        || !raw.bytes().all(|b| b > 0x20 && b < 0x7f)
    {
        return false;
    }
    let rest = if let Some(r) = raw.strip_prefix("https://") {
        r
    } else if let Some(r) = raw.strip_prefix("http://") {
        r
    } else {
        return false;
    };
    if rest.is_empty() || rest.contains('?') || rest.contains('#') || rest.contains('@') {
        return false;
    }
    let host_port = rest.split('/').next().unwrap_or("");
    !host_port.is_empty() && !host_port.starts_with(':')
}

pub fn validate_network_preferences(
    input: NetworkPreferences,
) -> Result<NetworkPreferences, ClientError> {
    let mut custom_relay_urls = Vec::with_capacity(input.custom_relay_urls.len());
    let mut seen = BTreeSet::new();
    for raw in input.custom_relay_urls {
        let trimmed = raw.trim().to_owned();
        if trimmed.is_empty() {
            continue;
        }
        if !is_valid_relay_url_str(&trimmed) {
            return Err(ClientError::invalid_input(format!(
                "invalid custom relay URL '{trimmed}'"
            )));
        }
        if seen.insert(trimmed.clone()) {
            custom_relay_urls.push(trimmed);
        }
        if custom_relay_urls.len() > MAX_CUSTOM_RELAY_URLS {
            return Err(ClientError::invalid_input(format!(
                "too many custom relay URLs (max {MAX_CUSTOM_RELAY_URLS})"
            )));
        }
    }

    #[cfg(target_arch = "wasm32")]
    if !input.use_official_relays && custom_relay_urls.is_empty() {
        return Err(ClientError::invalid_input(
            "Web runtime requires official relays or at least one custom relay URL",
        ));
    }

    let offline_sync_cache_mb = input.offline_sync_cache_mb;
    if !(MIN_OFFLINE_SYNC_CACHE_MB..=MAX_BLIND_CACHE_MB).contains(&offline_sync_cache_mb) {
        return Err(ClientError::invalid_input(format!(
            "offline_sync_cache_mb must be between {MIN_OFFLINE_SYNC_CACHE_MB} and {MAX_BLIND_CACHE_MB}"
        )));
    }
    let offline_sync_per_mailbox_mb = input.offline_sync_per_mailbox_mb;
    if offline_sync_per_mailbox_mb < MIN_OFFLINE_SYNC_PER_MAILBOX_MB {
        return Err(ClientError::invalid_input(format!(
            "offline_sync_per_mailbox_mb must be at least {MIN_OFFLINE_SYNC_PER_MAILBOX_MB}"
        )));
    }
    let blind_file_cache_mb = input.blind_file_cache_mb;
    if blind_file_cache_mb > MAX_BLIND_CACHE_MB {
        return Err(ClientError::invalid_input(format!(
            "blind_file_cache_mb must be at most {MAX_BLIND_CACHE_MB}"
        )));
    }
    let per_source_file_cache_mb = input.per_source_file_cache_mb;
    if per_source_file_cache_mb < MIN_PER_SOURCE_FILE_CACHE_MB {
        return Err(ClientError::invalid_input(format!(
            "per_source_file_cache_mb must be at least {MIN_PER_SOURCE_FILE_CACHE_MB}"
        )));
    }

    let mut push_agent_allowed_rules = Vec::with_capacity(input.push_agent_allowed_rules.len());
    let mut seen_push_rules = BTreeSet::new();
    for raw_rule in input.push_agent_allowed_rules {
        let trimmed = raw_rule.trim();
        if trimmed.is_empty() {
            continue;
        }
        let canonical = host::validate_push_agent_rule_str(trimmed)?;
        if seen_push_rules.insert(canonical.clone()) {
            push_agent_allowed_rules.push(canonical);
        }
        if push_agent_allowed_rules.len() > MAX_PUSH_AGENT_ALLOWED_RULES {
            return Err(ClientError::invalid_input(format!(
                "too many push_agent_allowed_rules (max {MAX_PUSH_AGENT_ALLOWED_RULES})"
            )));
        }
    }

    let push_agent_max_mailboxes_per_client = input.push_agent_max_mailboxes_per_client;
    if !(MIN_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT..=MAX_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT)
        .contains(&push_agent_max_mailboxes_per_client)
    {
        return Err(ClientError::invalid_input(format!(
            "push_agent_max_mailboxes_per_client must be between {MIN_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT} and {MAX_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT}"
        )));
    }
    let push_agent_vapid_subject =
        host::validate_push_vapid_subject(&input.push_agent_vapid_subject)?;

    let can_assist = platform_can_assist_offline_sync();
    let assist_offline_sync = can_assist && input.assist_offline_sync;
    let blind_custodian_whitelist_only = can_assist && input.blind_custodian_whitelist_only;
    let push_agent_mode = if can_assist {
        input.push_agent_mode
    } else {
        PushAgentModeKind::Off
    };
    let push_agent_allow_private_lan_targets =
        push_agent_mode == PushAgentModeKind::Private && input.push_agent_allow_private_lan_targets;

    Ok(NetworkPreferences {
        use_official_relays: input.use_official_relays,
        custom_relay_urls,
        enable_lan_discovery: input.enable_lan_discovery,
        assist_offline_sync,
        offline_sync_cache_mb,
        offline_sync_per_mailbox_mb,
        blind_file_cache_mb,
        per_source_file_cache_mb,
        blind_custodian_whitelist_only,
        auto_blind_file_max_mb: input.auto_blind_file_max_mb,
        blind_dedicated_only: input.blind_dedicated_only,
        push_agent_mode,
        push_agent_allowed_rules,
        push_agent_max_mailboxes_per_client,
        push_agent_allow_preview_forwarding: input.push_agent_allow_preview_forwarding,
        push_agent_allow_private_lan_targets,
        push_agent_vapid_subject,
        android_foreground_sync_enabled: input.android_foreground_sync_enabled,
    })
}

impl WireValue for PushAgentModeKind {
    fn encode(&self, encoder: &mut Encoder) {
        let tag = match self {
            Self::Off => 0,
            Self::Private => 1,
            Self::Public => 2,
        };
        encoder.unsigned(tag);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        match decoder.unsigned()? {
            0 => Ok(Self::Off),
            1 => Ok(Self::Private),
            2 => Ok(Self::Public),
            _ => Err(DecodeError::InvalidValue),
        }
    }
}

impl WireValue for NetworkPreferences {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(18);
        encoder.boolean(self.use_official_relays);
        encoder.array(self.custom_relay_urls.len() as u64);
        for url in &self.custom_relay_urls {
            encoder.text(url);
        }
        encoder.boolean(self.enable_lan_discovery);
        encoder.boolean(self.assist_offline_sync);
        encoder.unsigned(self.offline_sync_cache_mb);
        encoder.unsigned(u64::from(self.offline_sync_per_mailbox_mb));
        encoder.unsigned(self.blind_file_cache_mb);
        encoder.unsigned(u64::from(self.per_source_file_cache_mb));
        encoder.boolean(self.blind_custodian_whitelist_only);
        encoder.unsigned(u64::from(self.auto_blind_file_max_mb));
        encoder.boolean(self.blind_dedicated_only);
        self.push_agent_mode.encode(encoder);
        encoder.array(self.push_agent_allowed_rules.len() as u64);
        for rule in &self.push_agent_allowed_rules {
            encoder.text(rule);
        }
        encoder.unsigned(u64::from(self.push_agent_max_mailboxes_per_client));
        encoder.boolean(self.push_agent_allow_preview_forwarding);
        encoder.boolean(self.push_agent_allow_private_lan_targets);
        encoder.text(&self.push_agent_vapid_subject);
        encoder.boolean(self.android_foreground_sync_enabled);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(18)?;
        let use_official_relays = decoder.boolean()?;
        let url_len = decoder.bounded_array_len_max(MAX_CUSTOM_RELAY_URLS)?;
        let mut custom_relay_urls = Vec::with_capacity(url_len);
        let mut seen = BTreeSet::new();
        for _ in 0..url_len {
            let u = decoder.text(MAX_NETWORK_URL_BYTES)?;
            if !is_valid_relay_url_str(&u) || !seen.insert(u.clone()) {
                return Err(DecodeError::InvalidValue);
            }
            custom_relay_urls.push(u);
        }
        let enable_lan_discovery = decoder.boolean()?;
        let assist_offline_sync = decoder.boolean()?;
        let offline_sync_cache_mb = decoder.unsigned()?;
        if !(MIN_OFFLINE_SYNC_CACHE_MB..=MAX_BLIND_CACHE_MB).contains(&offline_sync_cache_mb) {
            return Err(DecodeError::InvalidValue);
        }
        let offline_sync_per_mailbox_mb =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        if offline_sync_per_mailbox_mb < MIN_OFFLINE_SYNC_PER_MAILBOX_MB {
            return Err(DecodeError::InvalidValue);
        }
        let blind_file_cache_mb = decoder.unsigned()?;
        if blind_file_cache_mb > MAX_BLIND_CACHE_MB {
            return Err(DecodeError::InvalidValue);
        }
        let per_source_file_cache_mb =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        if per_source_file_cache_mb < MIN_PER_SOURCE_FILE_CACHE_MB {
            return Err(DecodeError::InvalidValue);
        }
        let blind_custodian_whitelist_only = decoder.boolean()?;
        let auto_blind_file_max_mb =
            u32::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        let blind_dedicated_only = decoder.boolean()?;
        let push_agent_mode = PushAgentModeKind::decode(decoder)?;
        let rule_len = decoder.bounded_array_len_max(MAX_PUSH_AGENT_ALLOWED_RULES)?;
        let mut push_agent_allowed_rules = Vec::with_capacity(rule_len);
        let mut seen_rules = BTreeSet::new();
        for _ in 0..rule_len {
            let raw_rule = decoder.text(MAX_PUSH_AGENT_RULE_BYTES)?;
            let canonical = host::validate_push_agent_rule_str(&raw_rule)
                .map_err(|_| DecodeError::InvalidValue)?;
            if canonical != raw_rule || !seen_rules.insert(canonical.clone()) {
                return Err(DecodeError::InvalidValue);
            }
            push_agent_allowed_rules.push(canonical);
        }
        let push_agent_max_mailboxes_per_client =
            u16::try_from(decoder.unsigned()?).map_err(|_| DecodeError::InvalidValue)?;
        if !(MIN_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT..=MAX_PUSH_AGENT_MAX_MAILBOXES_PER_CLIENT)
            .contains(&push_agent_max_mailboxes_per_client)
        {
            return Err(DecodeError::InvalidValue);
        }
        let push_agent_allow_preview_forwarding = decoder.boolean()?;
        let push_agent_allow_private_lan_targets = decoder.boolean()?;
        let push_agent_vapid_subject = decoder.text(MAX_PUSH_VAPID_SUBJECT_BYTES)?;
        let validated_sub = host::validate_push_vapid_subject(&push_agent_vapid_subject)
            .map_err(|_| DecodeError::InvalidValue)?;
        if validated_sub != push_agent_vapid_subject {
            return Err(DecodeError::InvalidValue);
        }
        let android_foreground_sync_enabled = decoder.boolean()?;
        Ok(Self {
            use_official_relays,
            custom_relay_urls,
            enable_lan_discovery,
            assist_offline_sync,
            offline_sync_cache_mb,
            offline_sync_per_mailbox_mb,
            blind_file_cache_mb,
            per_source_file_cache_mb,
            blind_custodian_whitelist_only,
            auto_blind_file_max_mb,
            blind_dedicated_only,
            push_agent_mode,
            push_agent_allowed_rules,
            push_agent_max_mailboxes_per_client,
            push_agent_allow_preview_forwarding,
            push_agent_allow_private_lan_targets,
            push_agent_vapid_subject,
            android_foreground_sync_enabled,
        })
    }
}

impl WireValue for ClientPreferences {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(6);
        self.theme_mode.encode(encoder);
        self.locale.encode(encoder);
        self.ui_scale_mode.encode(encoder);
        encoder.unsigned(u64::from(self.ui_scale_pct.get()));
        encoder.array(self.surface_prefs.len() as u64);
        for (k, v) in &self.surface_prefs {
            encoder.array(2);
            encoder.text(k);
            encoder.text(v);
        }
        self.network.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(6)?;
        let theme_mode = ClientThemeMode::decode(decoder)?;
        let locale = ClientLocale::decode(decoder)?;
        let ui_scale_mode = ClientUiScaleMode::decode(decoder)?;
        let ui_scale_pct = u16::try_from(decoder.unsigned()?)
            .ok()
            .and_then(|v| UiScalePct::try_new(v, "ui_scale_pct").ok())
            .ok_or(DecodeError::InvalidValue)?;
        let pref_len = decoder.bounded_array_len_max(MAX_SURFACE_PREF_ENTRIES)?;
        let mut surface_prefs = BTreeMap::new();
        let mut prev_key: Option<String> = None;
        for _ in 0..pref_len {
            decoder.array(2)?;
            let k = decoder.text(MAX_SURFACE_PREF_KEY_BYTES)?;
            let v = decoder.text(MAX_SURFACE_PREF_VALUE_BYTES)?;
            if !is_valid_surface_pref_key(&k) {
                return Err(DecodeError::InvalidValue);
            }
            if let Some(prev) = &prev_key
                && k <= *prev
            {
                return Err(DecodeError::InvalidValue);
            }
            prev_key = Some(k.clone());
            surface_prefs.insert(k, v);
        }
        let network = NetworkPreferences::decode(decoder)?;
        Ok(Self {
            theme_mode,
            locale,
            ui_scale_mode,
            ui_scale_pct,
            surface_prefs,
            network,
        })
    }
}

impl WireValue for AccountRegistryRecord {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(5);
        encoder.text(&self.account_id.to_hex());
        encode_opt_text(encoder, self.label.as_deref());
        let user_hex = self.subject.map(|s| hex::encode(s.user.as_bytes()));
        let device_hex = self.subject.map(|s| hex::encode(s.device.as_bytes()));
        encode_opt_text(encoder, user_hex.as_deref());
        encode_opt_text(encoder, device_hex.as_deref());
        encoder.unsigned(self.created_at_ms);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(5)?;
        let raw_account_id = decoder.text(64)?;
        let account_id = AccountId::parse_lower_hex_strict(&raw_account_id)?;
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
                let user = UserId::from_hex(&u).map_err(|_| DecodeError::InvalidValue)?;
                let device = DeviceId::from_hex(&d).map_err(|_| DecodeError::InvalidValue)?;
                Some(DeviceRef { user, device })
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
        encoder.text(&self.active_account_id().to_hex());
        encoder.array(self.accounts.len() as u64);
        for record in &self.accounts {
            record.encode(encoder);
        }
        self.preferences.encode(encoder);
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let raw_active_id = decoder.text(64)?;
        let active_account_id = AccountId::parse_lower_hex_strict(&raw_active_id)?;
        let len = decoder.bounded_array_len_max(256)?;
        if len == 0 {
            return Err(DecodeError::InvalidValue);
        }
        let mut accounts = Vec::with_capacity(len);
        for _ in 0..len {
            accounts.push(AccountRegistryRecord::decode(decoder)?);
        }
        let preferences = ClientPreferences::decode(decoder)?;
        Self::from_parts(active_account_id, accounts, preferences)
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

pub(crate) fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| u64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn new_blank_record(label: Option<String>) -> Result<AccountRegistryRecord, ClientError> {
    Ok(AccountRegistryRecord {
        account_id: AccountId::generate()?,
        label: normalize_account_label(label)?,
        subject: None,
        created_at_ms: now_epoch_ms(),
    })
}

fn initial_registry() -> Result<AccountRegistryV1, ClientError> {
    let first = new_blank_record(None)?;
    Ok(AccountRegistryV1::single(
        first,
        ClientPreferences::default(),
    ))
}

fn resolve_account_key_file(key_file: Option<&str>, account_id: AccountId) -> Option<String> {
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

fn account_binding(root: &ResolvedRoot, account_id: AccountId) -> AccountBinding {
    AccountBinding {
        root_dir: root.dir_str.clone(),
        root_key: root.key.clone(),
        account_id,
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn account_data_dir_path(root: &Path, account_id: AccountId) -> PathBuf {
    root.join(ACCOUNTS_DIR_NAME).join(account_id.to_hex())
}

fn account_data_dir(root: &ResolvedRoot, account_id: AccountId) -> String {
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
    // Inspect the CBOR array header and leading version integer BEFORE checking V1 array arity,
    // so a newer registry format with a different field count still reports `StorageVersionTooNew`
    // rather than failing as corrupt bytes.
    let mut probe = Decoder::new(bytes);
    if let Ok(len) = probe.bounded_array_len_max(64)
        && len >= 1
        && let Ok(raw_ver) = probe.unsigned()
    {
        match evaluate_numeric_storage_gate(Some(raw_ver), false, STORAGE_VERSION_V1) {
            Ok(StorageGateAction::Ready) => {}
            Ok(StorageGateAction::Bootstrap(_) | StorageGateAction::Upgrade { .. })
            | Err(
                StorageGateError::MissingVersionOnNonEmptyStore
                | StorageGateError::CorruptVersionHeader,
            ) => {
                return Err(ClientError::new(
                    ClientErrorCode::StorageCorrupt,
                    format!(
                        "unsupported accounts registry version {raw_ver} (expected {STORAGE_VERSION_V1})"
                    ),
                ));
            }
            Err(StorageGateError::TooNew { found, supported }) => {
                return Err(ClientError::new(
                    ClientErrorCode::StorageVersionTooNew,
                    format!(
                        "accounts registry version {found} is newer than supported version {supported}"
                    ),
                ));
            }
        }
    }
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

/// Best-effort read-only lookup of the active account label and total local account count
/// for synthetic `/sys/node` reporting.
pub(crate) async fn read_account_summary(binding: &AccountBinding) -> (Option<String>, usize) {
    let Ok(root) = resolve_root(&binding.root_dir) else {
        return (None, 1);
    };
    let Ok(reg) = load_or_create_registry(&root).await else {
        return (None, 1);
    };
    let label = reg
        .accounts()
        .iter()
        .find(|a| a.account_id == binding.account_id)
        .and_then(|a| a.label.clone());
    (label, reg.accounts().len().max(1))
}

fn make_session_info(
    record: &AccountRegistryRecord,
    node_state: AccountNodeState,
) -> AccountSessionInfo {
    AccountSessionInfo {
        account_id: record.account_id.to_hex(),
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
fn native_account_store_exists(root: &Path, account_id: AccountId) -> bool {
    let dir = account_data_dir_path(root, account_id);
    dir.join("substrate.sqlite3").exists()
}

async fn purge_account_storage(
    root: &ResolvedRoot,
    account_id: AccountId,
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
    network: &NetworkPreferences,
) -> Result<u64, ClientError> {
    let binding = account_binding(root, record.account_id);
    let node_id = if let Some(existing_id) = host::find_open_node_for_binding(&binding)? {
        existing_id
    } else {
        let data_dir = account_data_dir(root, record.account_id);
        let acct_key_file = resolve_account_key_file(key_file, record.account_id);
        host::open_node_with_binding(
            data_dir,
            Some(root.dir_str.clone()),
            acct_key_file,
            bind_addr.map(str::to_owned),
            no_relay,
            network.clone(),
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
    open_accounts_workspace_with_network_overrides(
        root_dir,
        key_file,
        bind_addr,
        no_relay,
        NetworkPreferencesPatch::default(),
    )
    .await
}

/// Opens the accounts workspace after atomically applying and persisting any pre-boot
/// [`NetworkPreferencesPatch`] overrides BEFORE any account node starts.
///
/// Ensures CLI flags such as `--blind-whitelist-only`, `--blind-dedicated-only`, and
/// `--no-assist-offline-sync` govern node boot from tick zero with zero transient window.
pub async fn open_accounts_workspace_with_network_overrides(
    root_dir: String,
    key_file: Option<String>,
    bind_addr: Option<String>,
    no_relay: bool,
    network_overrides: NetworkPreferencesPatch,
) -> Result<AccountsWorkspace, ClientError> {
    host::run_on_runtime(async move {
        let root = resolve_root(&root_dir)?;
        let root_key = root.key.clone();
        let (workspace, reconcile_network) = with_root_lock(&root_key, async move {
            let (mut reg, overrides_changed) = update_registry(&root, move |current| {
                let mut dirty = false;
                let mut reg = match current {
                    Some(existing) => existing,
                    None => {
                        dirty = true;
                        initial_registry()?
                    }
                };
                let mut overridden = false;
                if !network_overrides.is_empty() {
                    let mut next_prefs = reg.preferences();
                    next_prefs.network = validate_network_preferences(
                        network_overrides.apply_to(next_prefs.network),
                    )?;
                    if reg.set_preferences(next_prefs) {
                        dirty = true;
                        overridden = true;
                    }
                }
                let to_write = dirty.then(|| reg.clone());
                Ok((to_write, (reg, overridden)))
            })
            .await?;
            let initial_reg = reg.clone();

            let mut sessions = Vec::with_capacity(reg.accounts().len());
            let mut pruned_ids = BTreeSet::new();
            let total = reg.accounts().len();

            let mut to_open: Vec<(AccountRegistryRecord, bool)> = Vec::with_capacity(total);
            for record in reg.accounts().iter().cloned() {
                let is_active = record.account_id == reg.active_account_id();
                let base_prune_eligible = !is_active && record.subject.is_none();

                #[cfg(not(target_arch = "wasm32"))]
                if base_prune_eligible
                    && (total - pruned_ids.len()) > 1
                    && host::find_open_node_for_binding(&account_binding(&root, record.account_id))?
                        .is_none()
                    && !native_account_store_exists(&root.path, record.account_id)
                    && purge_account_storage(&root, record.account_id, key_file.as_deref())
                        .await
                        .is_ok()
                {
                    pruned_ids.insert(record.account_id);
                    continue;
                }

                to_open.push((record, base_prune_eligible));
            }

            let network_prefs = reg.preferences().network;
            let open_futures = to_open
                .into_iter()
                .map(|(mut record, base_prune_eligible)| {
                    let root = &root;
                    let key_file = key_file.as_deref();
                    let bind_addr = bind_addr.as_deref();
                    let network_prefs = &network_prefs;
                    async move {
                        let res = open_or_reuse_account_node(
                            root,
                            &mut record,
                            key_file,
                            bind_addr,
                            no_relay,
                            network_prefs,
                        )
                        .await;
                        (record, base_prune_eligible, res)
                    }
                });
            let opened = n0_future::join_all(open_futures).await;

            for (record, base_prune_eligible, res) in opened {
                let can_prune_candidate = base_prune_eligible && (total - pruned_ids.len()) > 1;
                match res {
                    Ok(node_id) => {
                        let is_still_blank_idle = if can_prune_candidate && record.subject.is_none()
                        {
                            if let Some(fabric) = host::get_node_fabric(node_id)? {
                                matches!(fabric.enrollee_pairing_snapshot().await, Ok(None))
                            } else {
                                false
                            }
                        } else {
                            false
                        };

                        if is_still_blank_idle
                            && host::close_node(node_id).await.is_ok()
                            && purge_account_storage(&root, record.account_id, key_file.as_deref())
                                .await
                                .is_ok()
                        {
                            pruned_ids.insert(record.account_id);
                            continue;
                        }

                        if let Some(subj) = record.subject {
                            reg.set_subject(record.account_id, subj, false)?;
                        }
                        sessions.push(make_session_info(
                            &record,
                            AccountNodeState::Open { node_id },
                        ));
                    }
                    Err(err) => {
                        if let Some(subj) = record.subject {
                            reg.set_subject(record.account_id, subj, false)?;
                        }
                        sessions.push(make_session_info(
                            &record,
                            AccountNodeState::Failed { error: err },
                        ));
                    }
                }
            }

            if !pruned_ids.is_empty() {
                let _ = reg.prune_ids_or_seed_blank(&pruned_ids)?;
            }

            if reg != initial_reg {
                let updated = reg.clone();
                update_registry(&root, move |current| {
                    let target = match current {
                        Some(mut cur) => {
                            if !pruned_ids.is_empty() {
                                let _ = cur.prune_ids_or_seed_blank(&pruned_ids)?;
                            }
                            for rec in updated.accounts() {
                                if let Some(rec_subj) = rec.subject {
                                    match cur.set_subject(rec.account_id, rec_subj, true) {
                                        Ok(_) => {}
                                        Err(err) if err.code == ClientErrorCode::NotFound => {}
                                        Err(err) => return Err(err),
                                    }
                                }
                            }
                            cur
                        }
                        None => updated,
                    };
                    Ok((Some(target), ()))
                })
                .await?;
            }

            let final_prefs = reg.preferences();
            let reconcile = overrides_changed.then(|| final_prefs.network.clone());
            Ok((
                AccountsWorkspace {
                    root_dir: root.dir_str,
                    active_account_id: reg.active_account_id().to_hex(),
                    accounts: sessions,
                    preferences: final_prefs,
                },
                reconcile,
            ))
        })
        .await?;
        if let Some(net) = reconcile_network {
            host::reconcile_network_for_root(&root_key, &net).await?;
        }
        Ok(workspace)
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
        let session = with_root_lock(&root_key, async move {
            let (mut record, network_prefs) = update_registry(&root, move |current| {
                let mut reg = match current {
                    Some(existing) => existing,
                    None => initial_registry()?,
                };
                let candidate = reg.push_unique_blank(normalized_label.clone())?;
                let net = reg.preferences().network;
                Ok((Some(reg), (candidate, net)))
            })
            .await?;

            match open_or_reuse_account_node(
                &root,
                &mut record,
                key_file.as_deref(),
                bind_addr.as_deref(),
                no_relay,
                &network_prefs,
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
        .await?;
        host::notify_root_sys_topic(
            &root_key,
            crate::runtime_services::sys_views::SysWatchTopic::Node,
        );
        Ok(session)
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
    let account_id = AccountId::parse_input(&account_id)?;
    host::run_on_runtime(async move {
        let root = resolve_root(&root_dir)?;
        let root_key = root.key.clone();
        with_root_lock(&root_key, async move {
            let reg = read_registry(&root)
                .await?
                .ok_or_else(|| ClientError::not_found("accounts registry not found"))?;
            let mut record = reg.find(account_id).cloned().ok_or_else(|| {
                ClientError::not_found(format!("unknown account_id '{account_id}'"))
            })?;
            let network_prefs = reg.preferences().network;
            let prev = record.clone();
            match open_or_reuse_account_node(
                &root,
                &mut record,
                key_file.as_deref(),
                bind_addr.as_deref(),
                no_relay,
                &network_prefs,
            )
            .await
            {
                Ok(node_id) => {
                    if record != prev
                        && let Some(subj) = record.subject
                    {
                        let rec_id = record.account_id;
                        update_registry(&root, move |current| {
                            let Some(mut cur) = current else {
                                return Ok((None, ()));
                            };
                            match cur.set_subject(rec_id, subj, true) {
                                Ok(true) => Ok((Some(cur), ())),
                                Ok(false) => Ok((None, ())),
                                Err(err) if err.code == ClientErrorCode::NotFound => Ok((None, ())),
                                Err(err) => Err(err),
                            }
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
    let account_id = AccountId::parse_input(&account_id)?;
    host::run_on_runtime(async move {
        let root = resolve_root(&root_dir)?;
        let root_key = root.key.clone();
        with_root_lock(&root_key, async move {
            update_registry(&root, move |current| {
                let mut reg =
                    current.ok_or_else(|| ClientError::not_found("accounts registry not found"))?;
                let changed = reg.set_active(account_id)?;
                if changed {
                    Ok((Some(reg), account_id.to_hex()))
                } else {
                    Ok((None, account_id.to_hex()))
                }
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
    let account_id = AccountId::parse_input(&account_id)?;
    let normalized = normalize_account_label(label)?;
    host::run_on_runtime(async move {
        let root = resolve_root(&root_dir)?;
        let root_key = root.key.clone();
        let updated = with_root_lock(&root_key, async move {
            update_registry(&root, move |current| {
                let mut reg =
                    current.ok_or_else(|| ClientError::not_found("accounts registry not found"))?;
                let changed = reg.set_label(account_id, normalized.clone())?;
                if changed {
                    Ok((Some(reg), normalized))
                } else {
                    Ok((None, normalized))
                }
            })
            .await
        })
        .await?;
        host::notify_root_sys_topic(
            &root_key,
            crate::runtime_services::sys_views::SysWatchTopic::Node,
        );
        Ok(updated)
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
    let account_id = AccountId::parse_input(&account_id)?;
    host::run_on_runtime(async move {
        let root = resolve_root(&root_dir)?;
        let root_key = root.key.clone();
        let workspace = with_root_lock(&root_key, async move {
            let reg = read_registry(&root)
                .await?
                .ok_or_else(|| ClientError::not_found("accounts registry not found"))?;
            if !reg.contains(account_id) {
                return Err(ClientError::not_found(format!(
                    "unknown account_id '{account_id}'"
                )));
            }

            let binding = account_binding(&root, account_id);
            close_nodes_for_binding(&binding).await?;
            purge_account_storage(&root, account_id, key_file.as_deref()).await?;

            let (updated_reg, created_replacement_id) = update_registry(&root, move |current| {
                let mut reg =
                    current.ok_or_else(|| ClientError::not_found("accounts registry not found"))?;
                let created_replacement_id = reg.remove_or_seed_blank(account_id)?;
                Ok((Some(reg.clone()), (reg, created_replacement_id)))
            })
            .await?;

            let mut sessions = Vec::with_capacity(updated_reg.accounts().len());
            for mut record in updated_reg.accounts().iter().cloned() {
                let b = account_binding(&root, record.account_id);
                if created_replacement_id == Some(record.account_id) {
                    let net = updated_reg.preferences().network;
                    match open_or_reuse_account_node(
                        &root,
                        &mut record,
                        key_file.as_deref(),
                        bind_addr.as_deref(),
                        no_relay,
                        &net,
                    )
                    .await
                    {
                        Ok(node_id) => sessions.push(make_session_info(
                            &record,
                            AccountNodeState::Open { node_id },
                        )),
                        Err(err) => sessions.push(make_session_info(
                            &record,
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
                    sessions.push(make_session_info(&record, node_state));
                }
            }

            Ok(AccountsWorkspace {
                root_dir: root.dir_str,
                active_account_id: updated_reg.active_account_id().to_hex(),
                accounts: sessions,
                preferences: updated_reg.preferences(),
            })
        })
        .await?;
        host::notify_root_sys_topic(
            &root_key,
            crate::runtime_services::sys_views::SysWatchTopic::Node,
        );
        Ok(workspace)
    })
    .await
}

pub async fn update_client_preferences(
    root_dir: String,
    mut preferences: ClientPreferences,
) -> Result<ClientPreferences, ClientError> {
    preferences.network = validate_network_preferences(preferences.network)?;
    host::run_on_runtime(async move {
        let root = resolve_root(&root_dir)?;
        let root_key = root.key.clone();
        let (saved, network_changed) = with_root_lock(&root_key, async move {
            update_registry(&root, move |current| {
                let mut reg =
                    current.ok_or_else(|| ClientError::not_found("accounts registry not found"))?;
                let net_changed = reg.preferences().network != preferences.network;
                if !reg.set_preferences(preferences.clone()) {
                    return Ok((None, (preferences, false)));
                }
                Ok((Some(reg), (preferences, net_changed)))
            })
            .await
        })
        .await?;
        if network_changed {
            host::reconcile_network_for_root(&root_key, &saved.network).await?;
        }
        Ok(saved)
    })
    .await
}

/// Atomically updates client preferences by merging a partial [`NetworkPreferencesPatch`] onto
/// the currently persisted [`NetworkPreferences`] under the workspace root lock, so omitted
/// optional fields (such as blind custodian privacy flags) are strictly preserved.
pub async fn update_client_preferences_with_network_patch(
    root_dir: String,
    theme_mode: ClientThemeMode,
    locale: ClientLocale,
    ui_scale_mode: ClientUiScaleMode,
    ui_scale_pct: UiScalePct,
    surface_prefs: BTreeMap<String, String>,
    network_patch: NetworkPreferencesPatch,
) -> Result<ClientPreferences, ClientError> {
    host::run_on_runtime(async move {
        let root = resolve_root(&root_dir)?;
        let root_key = root.key.clone();
        let (saved, network_changed) = with_root_lock(&root_key, async move {
            update_registry(&root, move |current| {
                let mut reg =
                    current.ok_or_else(|| ClientError::not_found("accounts registry not found"))?;
                let existing_network = reg.preferences().network;
                let merged_network =
                    validate_network_preferences(network_patch.clone().apply_to(existing_network))?;
                let next_prefs = ClientPreferences {
                    theme_mode,
                    locale,
                    ui_scale_mode,
                    ui_scale_pct,
                    surface_prefs: surface_prefs.clone(),
                    network: merged_network,
                };
                let net_changed = reg.preferences().network != next_prefs.network;
                if !reg.set_preferences(next_prefs.clone()) {
                    return Ok((None, (next_prefs, false)));
                }
                Ok((Some(reg), (next_prefs, net_changed)))
            })
            .await
        })
        .await?;
        if network_changed {
            host::reconcile_network_for_root(&root_key, &saved.network).await?;
        }
        Ok(saved)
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
        for record in reg.accounts() {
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
        if let Ok(Some(pairing)) = fabric.enrollee_pairing_snapshot().await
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
    let root = resolve_root(&binding.root_dir)?;
    let root_key = root.key.clone();
    with_root_lock(&root_key, async move {
        update_registry(&root, move |current| {
            let mut reg =
                current.ok_or_else(|| ClientError::not_found("accounts registry not found"))?;
            let changed = reg.set_subject(binding.account_id, subject, false)?;
            if changed {
                Ok((Some(reg), ()))
            } else {
                Ok((None, ()))
            }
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
        let a1_hex = "0123456789abcdef0123456789abcdef";
        let a2_hex = "fedcba9876543210fedcba9876543210";
        let a1 = AccountId::parse_input(a1_hex).expect("a1");
        let a2 = AccountId::parse_input(a2_hex).expect("a2");
        let subj1 = DeviceRef {
            user: UserId::from_bytes([0x11_u8; 32]),
            device: DeviceId::from_bytes([0x22_u8; 32]),
        };
        let reg = AccountRegistryV1::from_parts(
            a2,
            vec![
                AccountRegistryRecord {
                    account_id: a1,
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
            ClientPreferences {
                theme_mode: ClientThemeMode::Dark,
                locale: ClientLocale::ZhCn,
                ui_scale_mode: ClientUiScaleMode::Manual,
                ui_scale_pct: UiScalePct::new_const(125),
                surface_prefs: BTreeMap::from([
                    ("dockOpacityPct".to_owned(), "72".to_owned()),
                    ("wallpaperFit".to_owned(), "contain".to_owned()),
                ]),
                network: NetworkPreferences {
                    use_official_relays: true,
                    custom_relay_urls: vec!["https://relay.example.com:8443".to_owned()],
                    enable_lan_discovery: false,
                    assist_offline_sync: true,
                    offline_sync_cache_mb: 1024,
                    offline_sync_per_mailbox_mb: 32,
                    blind_file_cache_mb: 1_048_576,
                    per_source_file_cache_mb: 128,
                    blind_custodian_whitelist_only: true,
                    auto_blind_file_max_mb: 128,
                    blind_dedicated_only: true,
                    push_agent_mode: PushAgentModeKind::Private,
                    push_agent_allowed_rules: vec!["ntfy.example.com/up*".to_owned()],
                    push_agent_max_mailboxes_per_client: 64,
                    push_agent_allow_preview_forwarding: true,
                    push_agent_allow_private_lan_targets: true,
                    push_agent_vapid_subject: "mailto:ops@example.com".to_owned(),
                    android_foreground_sync_enabled: false,
                },
            },
        )
        .expect("valid registry");
        let bytes = reg.to_canonical_bytes();
        let decoded = AccountRegistryV1::from_canonical_bytes(&bytes).expect("decode registry");
        assert_eq!(decoded, reg);

        // Constructing a registry with a duplicate UserId or missing active account must fail closed.
        let mut dup_accounts = reg.accounts().to_vec();
        dup_accounts[1].subject = Some(subj1);
        assert!(AccountRegistryV1::from_parts(a2, dup_accounts, reg.preferences()).is_err());
        assert!(
            AccountRegistryV1::from_parts(
                AccountId::parse_input("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").expect("a3"),
                reg.accounts().to_vec(),
                reg.preferences(),
            )
            .is_err()
        );
        assert!(AccountRegistryV1::from_parts(a1, Vec::new(), reg.preferences()).is_err());

        // Malformed wire record with user_hex present and device_hex absent must be rejected on decode.
        let mut enc = Encoder::default();
        enc.array(5);
        enc.text(a1_hex);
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
                    reg.accounts()
                        .iter()
                        .any(|a| a.account_id == reg.active_account_id())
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
        let id = AccountId::parse_input("0123456789abcdef0123456789abcdef").expect("id");
        let valid = AccountRegistryV1::single(
            AccountRegistryRecord {
                account_id: id,
                label: Some("Primary".to_owned()),
                subject: Some(DeviceRef {
                    user: UserId::from_bytes([0x11; 32]),
                    device: DeviceId::from_bytes([0x22; 32]),
                }),
                created_at_ms: 1_750_000_000_000,
            },
            ClientPreferences::default(),
        );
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

    #[test]
    fn decode_registry_bytes_detects_newer_version_regardless_of_array_arity() {
        // Simulate a future v2 account registry with 5 array elements instead of v1's 4.
        let mut enc_v2 = Encoder::default();
        enc_v2.array(5);
        enc_v2.unsigned(2);
        enc_v2.text("0123456789abcdef0123456789abcdef");
        enc_v2.array(0);
        enc_v2.array(0);
        enc_v2.text("future-v2-field");
        let err_v2 = decode_registry_bytes(&enc_v2.into_bytes()).expect_err("v2 must fail");
        assert_eq!(err_v2.code, ClientErrorCode::StorageVersionTooNew);

        // Version 0 and truncated/non-CBOR bytes report StorageCorrupt, not StorageVersionTooNew.
        let mut enc_v0 = Encoder::default();
        enc_v0.array(4);
        enc_v0.unsigned(0);
        let err_v0 = decode_registry_bytes(&enc_v0.into_bytes()).expect_err("v0 must fail");
        assert_eq!(err_v0.code, ClientErrorCode::StorageCorrupt);

        let err_garbage = decode_registry_bytes(b"not-cbor").expect_err("garbage must fail");
        assert_eq!(err_garbage.code, ClientErrorCode::StorageCorrupt);
    }
}
