//! Rust-owned isolated Web Push preview decryption keyring (`spacekernel-push-preview:v1`).
//!
//! Security & isolation guarantees:
//! - Preview decryption keys (`notify_aead_key` and `envelope_aad`) are wrapped and persisted
//!   strictly inside Rust (`host-wasm`) and are never exposed to `apps/host` UI JavaScript.
//! - Uses a dedicated IndexedDB database (`spacekernel-push-preview:v1`) completely separate from
//!   the main node database so Service Worker cold wakeups never contend with worker DB locks.
//! - Uses an independent non-extractable WebCrypto `AES-GCM-256` KEK stored in object store
//!   `"meta"` under `"kek_v1"`, bound to a single active account (`"account_id"`).
//! - Each wrapped entry in `"entries"` is keyed by 64-char lowercase `mailbox_id_hex` and holds
//!   `{ iv: Uint8Array(12), ciphertext: Uint8Array }` encrypting `[notify_aead_key(32B) ||
//!   envelope_aad(32B)]` with AAD `utf8("spacekernel-push-preview:v1:" + mailbox_id_hex)`.
//! - Disabling previews, locking, closing, switching accounts, or removing an account atomically
//!   clears all wrapped entries and deletes `kek_v1`.

use std::fmt;
use std::sync::{Mutex, OnceLock};

use serde_json::Value;
#[cfg(any(target_arch = "wasm32", test))]
use space_os::runtime_services::model::{WatchBatch, WatchEventKind};
use zeroize::Zeroizing;

/// Dedicated IndexedDB database name shared with the PWA Service Worker.
pub const PREVIEW_DB_NAME: &str = "spacekernel-push-preview:v1";
/// IndexedDB schema version for `spacekernel-push-preview:v1`.
pub const PREVIEW_DB_VERSION: u32 = 1;
/// Non-blocking Web Lock name coordinating worker syncs against concurrent accesses.
pub const PREVIEW_LOCK_NAME: &str = "spacekernel-push-preview-ring";
/// Object store holding `"kek_v1"` (non-extractable `CryptoKey`) and `"account_id"`.
pub const STORE_META: &str = "meta";
/// Object store holding AES-GCM wrapped preview key records keyed by `mailbox_id_hex`.
pub const STORE_ENTRIES: &str = "entries";
/// Object store holding bounded Service Worker deduplication pin IDs.
pub const STORE_SEEN_PINS: &str = "seen_pins";
/// Key under [`STORE_META`] for the non-extractable AES-GCM-256 KEK.
pub const META_KEY_KEK_V1: &str = "kek_v1";
/// Key under [`STORE_META`] binding wrapped entries to the single active account identity.
pub const META_KEY_ACCOUNT_ID: &str = "account_id";
/// Domain-separation prefix for per-mailbox AES-GCM additional authenticated data.
pub const PREVIEW_AAD_PREFIX: &str = "spacekernel-push-preview:v1:";
/// AES-GCM IV byte length.
pub const GCM_IV_LEN: usize = 12;
/// Canonical plaintext length: `notify_aead_key(32B) || envelope_aad(32B)`.
pub const PREVIEW_KEY_MATERIAL_LEN: usize = 64;

/// Structured errors for preview keyring encoding and Web persistence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PreviewRingError {
    InvalidMailboxIdHex,
    InvalidPlaintextLength,
    #[cfg(target_arch = "wasm32")]
    WebCrypto(String),
    #[cfg(target_arch = "wasm32")]
    IndexedDb(String),
}

impl fmt::Display for PreviewRingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMailboxIdHex => {
                f.write_str("mailbox_id_hex must be 64 lowercase hexadecimal characters")
            }
            Self::InvalidPlaintextLength => {
                f.write_str("preview key material plaintext must be exactly 64 bytes")
            }
            #[cfg(target_arch = "wasm32")]
            Self::WebCrypto(msg) => write!(f, "web crypto error: {msg}"),
            #[cfg(target_arch = "wasm32")]
            Self::IndexedDb(msg) => write!(f, "indexeddb error: {msg}"),
        }
    }
}

impl std::error::Error for PreviewRingError {}

/// Encodes a 32-byte mailbox identifier as 64 lowercase hex characters.
pub fn encode_mailbox_id_hex(mailbox_id: &[u8; 32]) -> String {
    hex::encode(mailbox_id)
}

/// Validates that `raw` is a canonical 64-character lowercase hexadecimal mailbox identifier.
pub fn is_valid_mailbox_id_hex(raw: &str) -> bool {
    raw.len() == 64 && raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Builds canonical AES-GCM AAD bytes `utf8("spacekernel-push-preview:v1:" + mailbox_id_hex)`.
pub fn build_entry_aad(mailbox_id_hex: &str) -> Result<Vec<u8>, PreviewRingError> {
    if !is_valid_mailbox_id_hex(mailbox_id_hex) {
        return Err(PreviewRingError::InvalidMailboxIdHex);
    }
    let mut aad = Vec::with_capacity(PREVIEW_AAD_PREFIX.len() + mailbox_id_hex.len());
    aad.extend_from_slice(PREVIEW_AAD_PREFIX.as_bytes());
    aad.extend_from_slice(mailbox_id_hex.as_bytes());
    Ok(aad)
}

/// Packs canonical preview key material `[notify_aead_key(32B) || envelope_aad(32B)]`
/// into a zeroizing fixed-size buffer.
pub fn pack_preview_key_material(
    notify_aead_key: &[u8; 32],
    envelope_aad: &[u8; 32],
) -> Zeroizing<[u8; PREVIEW_KEY_MATERIAL_LEN]> {
    let mut out = Zeroizing::new([0u8; PREVIEW_KEY_MATERIAL_LEN]);
    out[..32].copy_from_slice(notify_aead_key);
    out[32..].copy_from_slice(envelope_aad);
    out
}

/// Unpacks canonical 64-byte preview key material into `(notify_aead_key, envelope_aad)`.
pub fn unpack_preview_key_material(
    bytes: &[u8],
) -> Result<(Zeroizing<[u8; 32]>, [u8; 32]), PreviewRingError> {
    if bytes.len() != PREVIEW_KEY_MATERIAL_LEN {
        return Err(PreviewRingError::InvalidPlaintextLength);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    let mut aad = [0u8; 32];
    key.copy_from_slice(&bytes[..32]);
    aad.copy_from_slice(&bytes[32..]);
    Ok((key, aad))
}

/// Lifecycle synchronization action derived after a host command or watch batch executes.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum PreviewLifecycleAction {
    SyncNode(u64),
    Wipe,
    WipeThenSyncNode(u64),
}

/// Non-secret command parameters needed for active-account / active-node lifecycle fencing.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PreviewCommandMeta {
    pub node_id: Option<u64>,
    pub account_id: Option<String>,
}

impl PreviewCommandMeta {
    pub(crate) fn from_params(params: &Value) -> Self {
        Self {
            node_id: params.get("nodeId").and_then(Value::as_u64),
            account_id: params
                .get("accountId")
                .and_then(Value::as_str)
                .map(str::to_owned),
        }
    }
}

/// Generation-fenced preview-ring action ready for serialized execution under `ring_gate()`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct PlannedPreviewAction {
    pub generation: u64,
    pub expected_node_id: Option<u64>,
    pub action: PreviewLifecycleAction,
}

/// Authoritative ownership state binding the single-account preview keyring (`spacekernel-push-preview:v1`)
/// to at most one active account/node and monotonic lifecycle generation.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct PreviewRingOwnership {
    active_account_id: Option<String>,
    active_node_id: Option<u64>,
    generation: u64,
}

static PREVIEW_OWNERSHIP: OnceLock<Mutex<PreviewRingOwnership>> = OnceLock::new();

fn ownership_state() -> &'static Mutex<PreviewRingOwnership> {
    PREVIEW_OWNERSHIP.get_or_init(|| Mutex::new(PreviewRingOwnership::default()))
}

pub(crate) fn current_generation() -> u64 {
    ownership_state()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .generation
}

#[cfg(target_arch = "wasm32")]
fn is_planned_action_current(expected_gen: u64, expected_node_id: Option<u64>) -> bool {
    ownership_state()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_current(expected_gen, expected_node_id)
}

pub(crate) fn plan_command_lifecycle(
    command: &str,
    start_gen: u64,
    meta: &PreviewCommandMeta,
    result: Option<&Value>,
) -> Option<PlannedPreviewAction> {
    let mut guard = ownership_state().lock().unwrap_or_else(|e| e.into_inner());
    guard.plan_command(command, start_gen, meta, result)
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn plan_watch_batch_lifecycle(
    node_id: u64,
    batch: &WatchBatch,
) -> Option<PlannedPreviewAction> {
    let guard = ownership_state().lock().unwrap_or_else(|e| e.into_inner());
    guard.plan_watch_batch(node_id, batch)
}

fn extract_node_id(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.get("nodeId").and_then(Value::as_u64))
}

fn extract_account_session_open_node_id(value: &Value) -> Option<u64> {
    let state = value.get("nodeState")?;
    if state.get("kind").and_then(Value::as_str) == Some("open") {
        return state.get("nodeId").and_then(Value::as_u64);
    }
    None
}

fn extract_active_workspace_open_node_id(result: &Value) -> Option<u64> {
    let active_id = result.get("activeAccountId").and_then(Value::as_str)?;
    let accounts = result.get("accounts").and_then(Value::as_array)?;
    for acct in accounts {
        if acct.get("accountId").and_then(Value::as_str) != Some(active_id) {
            continue;
        }
        return extract_account_session_open_node_id(acct);
    }
    None
}

impl PreviewRingOwnership {
    #[cfg_attr(
        not(target_arch = "wasm32"),
        allow(
            dead_code,
            reason = "checked before IDB writes on wasm32 and in desktop unit tests"
        )
    )]
    pub(crate) fn is_current(&self, expected_gen: u64, expected_node_id: Option<u64>) -> bool {
        if self.generation != expected_gen {
            return false;
        }
        if let Some(nid) = expected_node_id {
            return self.active_node_id == Some(nid);
        }
        true
    }

    fn allows_node_sync(&mut self, node_id: u64, start_gen: u64) -> bool {
        if start_gen != self.generation {
            return false;
        }
        match self.active_node_id {
            Some(active) => active == node_id,
            None => {
                if self.generation == 0 && self.active_account_id.is_none() {
                    self.active_node_id = Some(node_id);
                    true
                } else {
                    false
                }
            }
        }
    }

    pub(crate) fn plan_command(
        &mut self,
        command: &str,
        start_gen: u64,
        meta: &PreviewCommandMeta,
        result: Option<&Value>,
    ) -> Option<PlannedPreviewAction> {
        match command {
            "open_accounts_workspace" => {
                let ws = result?;
                let next_acct = ws
                    .get("activeAccountId")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                let next_node = extract_active_workspace_open_node_id(ws);
                self.active_account_id = next_acct;
                self.active_node_id = next_node;
                self.generation = self.generation.saturating_add(1);
                let generation = self.generation;
                match next_node {
                    Some(node_id) => Some(PlannedPreviewAction {
                        generation,
                        expected_node_id: Some(node_id),
                        action: PreviewLifecycleAction::SyncNode(node_id),
                    }),
                    None => Some(PlannedPreviewAction {
                        generation,
                        expected_node_id: None,
                        action: PreviewLifecycleAction::Wipe,
                    }),
                }
            }
            "set_active_account" => {
                let next_acct = result
                    .and_then(Value::as_str)
                    .or(meta.account_id.as_deref())
                    .map(str::to_owned);
                self.active_account_id = next_acct;
                self.active_node_id = None;
                self.generation = self.generation.saturating_add(1);
                Some(PlannedPreviewAction {
                    generation: self.generation,
                    expected_node_id: None,
                    action: PreviewLifecycleAction::Wipe,
                })
            }
            "close_accounts_workspace" => {
                self.active_account_id = None;
                self.active_node_id = None;
                self.generation = self.generation.saturating_add(1);
                Some(PlannedPreviewAction {
                    generation: self.generation,
                    expected_node_id: None,
                    action: PreviewLifecycleAction::Wipe,
                })
            }
            "remove_account" => {
                if let Some(ws) = result {
                    let next_acct = ws
                        .get("activeAccountId")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let next_node = extract_active_workspace_open_node_id(ws);
                    let removed_inactive = self.active_account_id.is_some()
                        && meta.account_id.is_some()
                        && meta.account_id != self.active_account_id
                        && next_acct == self.active_account_id
                        && next_node == self.active_node_id;
                    if removed_inactive {
                        return None;
                    }
                    self.active_account_id = next_acct;
                    self.active_node_id = next_node;
                    self.generation = self.generation.saturating_add(1);
                    let generation = self.generation;
                    match next_node {
                        Some(node_id) => Some(PlannedPreviewAction {
                            generation,
                            expected_node_id: Some(node_id),
                            action: PreviewLifecycleAction::WipeThenSyncNode(node_id),
                        }),
                        None => Some(PlannedPreviewAction {
                            generation,
                            expected_node_id: None,
                            action: PreviewLifecycleAction::Wipe,
                        }),
                    }
                } else {
                    if self.active_account_id.is_some()
                        && meta.account_id.is_some()
                        && meta.account_id != self.active_account_id
                    {
                        return None;
                    }
                    self.active_node_id = None;
                    self.generation = self.generation.saturating_add(1);
                    Some(PlannedPreviewAction {
                        generation: self.generation,
                        expected_node_id: None,
                        action: PreviewLifecycleAction::Wipe,
                    })
                }
            }
            "reopen_account" => {
                let target_acct = result
                    .and_then(|v| v.get("accountId").and_then(Value::as_str))
                    .or(meta.account_id.as_deref());
                if let (Some(active_acct), Some(target)) =
                    (self.active_account_id.as_deref(), target_acct)
                    && active_acct != target
                {
                    return None;
                }
                if start_gen != self.generation {
                    return None;
                }
                self.generation = self.generation.saturating_add(1);
                let generation = self.generation;
                if let Some(node_id) = result.and_then(extract_account_session_open_node_id) {
                    if self.active_account_id.is_none() {
                        self.active_account_id = target_acct.map(str::to_owned);
                    }
                    self.active_node_id = Some(node_id);
                    Some(PlannedPreviewAction {
                        generation,
                        expected_node_id: Some(node_id),
                        action: PreviewLifecycleAction::WipeThenSyncNode(node_id),
                    })
                } else {
                    self.active_node_id = None;
                    Some(PlannedPreviewAction {
                        generation,
                        expected_node_id: None,
                        action: PreviewLifecycleAction::Wipe,
                    })
                }
            }
            "close_node" | "lock" | "lock_node" => {
                if let (Some(active_nid), Some(target_nid)) = (self.active_node_id, meta.node_id)
                    && active_nid != target_nid
                {
                    return None;
                }
                if command == "close_node" {
                    self.active_node_id = None;
                }
                self.generation = self.generation.saturating_add(1);
                Some(PlannedPreviewAction {
                    generation: self.generation,
                    expected_node_id: None,
                    action: PreviewLifecycleAction::Wipe,
                })
            }
            "open_node" => {
                let node_id = result.and_then(extract_node_id)?;
                if start_gen != self.generation {
                    return None;
                }
                if self.active_account_id.is_some()
                    && self.active_node_id.is_some_and(|active| active != node_id)
                {
                    return None;
                }
                self.active_node_id = Some(node_id);
                self.generation = self.generation.saturating_add(1);
                Some(PlannedPreviewAction {
                    generation: self.generation,
                    expected_node_id: Some(node_id),
                    action: PreviewLifecycleAction::SyncNode(node_id),
                })
            }
            // `create_account_slot` returns `AccountSessionInfo` before switching accounts;
            // do not disturb the currently active account's preview keyring until `set_active_account`.
            "create_account_slot" => None,
            "enrollee_pairing_status" | "join_pairing" => {
                let enrolled =
                    result.and_then(|v| v.get("phase")).and_then(Value::as_str) == Some("enrolled");
                if !enrolled {
                    return None;
                }
                let node_id = meta.node_id?;
                if !self.allows_node_sync(node_id, start_gen) {
                    return None;
                }
                Some(PlannedPreviewAction {
                    generation: self.generation,
                    expected_node_id: Some(node_id),
                    action: PreviewLifecycleAction::SyncNode(node_id),
                })
            }
            "push_set_preferences"
            | "push_set_muted_domain"
            | "push_update_device_subscription"
            | "push_trigger_sync"
            | "push_set_custom_agent"
            | "push_clear_custom_agent"
            | "unlock_node"
            | "create_node_identity"
            | "recover_node_identity"
            | "commit_create_space"
            | "claim_invitation"
            | "remove_space" => {
                result?;
                let node_id = meta.node_id.or_else(|| result.and_then(extract_node_id))?;
                if !self.allows_node_sync(node_id, start_gen) {
                    return None;
                }
                Some(PlannedPreviewAction {
                    generation: self.generation,
                    expected_node_id: Some(node_id),
                    action: PreviewLifecycleAction::SyncNode(node_id),
                })
            }
            _ => None,
        }
    }

    #[cfg(any(target_arch = "wasm32", test))]
    pub(crate) fn plan_watch_batch(
        &self,
        node_id: u64,
        batch: &WatchBatch,
    ) -> Option<PlannedPreviewAction> {
        if self.active_node_id != Some(node_id) {
            return None;
        }
        let action = classify_watch_batch_action(node_id, batch)?;
        Some(PlannedPreviewAction {
            generation: self.generation,
            expected_node_id: Some(node_id),
            action,
        })
    }
}

/// Determines which preview-ring lifecycle action must run for a watch event batch.
#[cfg(any(target_arch = "wasm32", test))]
pub(crate) fn classify_watch_batch_action(
    node_id: u64,
    batch: &WatchBatch,
) -> Option<PreviewLifecycleAction> {
    let mut retired = false;
    let mut needs_sync = batch.lagged;
    for ev in &batch.events {
        match ev.kind {
            WatchEventKind::LocalRetired => retired = true,
            WatchEventKind::HostChanged | WatchEventKind::SpaceChanged => {
                needs_sync = true;
            }
            _ => {}
        }
    }
    if retired {
        Some(PreviewLifecycleAction::Wipe)
    } else if needs_sync {
        Some(PreviewLifecycleAction::SyncNode(node_id))
    } else {
        None
    }
}

#[cfg(target_arch = "wasm32")]
mod wasm_impl {
    use std::cell::{Cell, RefCell};
    use std::future::poll_fn;
    use std::rc::Rc;
    use std::sync::OnceLock;
    use std::task::{Poll, Waker};

    use js_sys::{Array, ArrayBuffer, Function, Object, Promise, Reflect, Uint8Array};
    use space_os::runtime_services::host;
    use space_os::runtime_services::model::{NodeIdentityState, PushPreviewRingEntry};
    use tokio::sync::Mutex as AsyncMutex;
    use wasm_bindgen::{JsCast, JsValue, closure::Closure};
    use wasm_bindgen_futures::JsFuture;
    use web_sys::{
        AesGcmParams, AesKeyGenParams, Crypto, CryptoKey, Event, IdbDatabase, IdbFactory,
        IdbOpenDbRequest, IdbRequest, IdbTransaction, IdbTransactionMode, SubtleCrypto,
    };

    use super::{
        GCM_IV_LEN, META_KEY_ACCOUNT_ID, META_KEY_KEK_V1, PREVIEW_DB_NAME, PREVIEW_DB_VERSION,
        PREVIEW_LOCK_NAME, PreviewLifecycleAction, PreviewRingError, STORE_ENTRIES, STORE_META,
        STORE_SEEN_PINS, build_entry_aad, encode_mailbox_id_hex, pack_preview_key_material,
    };

    const IDB_BLOCKED_TIMEOUT_MS: i32 = 5_000;

    fn ring_gate() -> &'static AsyncMutex<()> {
        static GATE: OnceLock<AsyncMutex<()>> = OnceLock::new();
        GATE.get_or_init(|| AsyncMutex::new(()))
    }

    #[derive(Clone)]
    struct VerifiedNonExtractableKek(CryptoKey);

    impl VerifiedNonExtractableKek {
        fn verify(kek: CryptoKey) -> Result<Self, PreviewRingError> {
            if kek.extractable() {
                return Err(PreviewRingError::WebCrypto(
                    "refusing extractable preview wrapping key".into(),
                ));
            }
            if kek.type_() != "secret" {
                return Err(PreviewRingError::WebCrypto(
                    "preview wrapping key must have type 'secret'".into(),
                ));
            }
            let algo = kek.algorithm().map_err(|_| {
                PreviewRingError::WebCrypto("preview wrapping key algorithm unavailable".into())
            })?;
            let name = Reflect::get(&algo, &JsValue::from_str("name"))
                .ok()
                .and_then(|v| v.as_string());
            let length = Reflect::get(&algo, &JsValue::from_str("length"))
                .ok()
                .and_then(|v| v.as_f64());
            if name.as_deref() != Some("AES-GCM") || length != Some(256.0) {
                return Err(PreviewRingError::WebCrypto(
                    "unexpected preview wrapping key algorithm or length".into(),
                ));
            }
            let usages = Array::from(&kek.usages());
            let mut has_enc = false;
            let mut has_dec = false;
            for idx in 0..usages.length() {
                match usages.get(idx).as_string().as_deref() {
                    Some("encrypt") => has_enc = true,
                    Some("decrypt") => has_dec = true,
                    _ => {
                        return Err(PreviewRingError::WebCrypto(
                            "preview wrapping key has unexpected usage".into(),
                        ));
                    }
                }
            }
            if usages.length() != 2 || !has_enc || !has_dec {
                return Err(PreviewRingError::WebCrypto(
                    "preview wrapping key missing exact encrypt/decrypt usages".into(),
                ));
            }
            Ok(Self(kek))
        }

        fn as_crypto_key(&self) -> &CryptoKey {
            &self.0
        }
    }

    struct DbCloseGuard(IdbDatabase);
    impl Drop for DbCloseGuard {
        fn drop(&mut self) {
            self.0.close();
        }
    }

    enum OneshotState<T> {
        Pending(Option<Waker>),
        Ready(Result<T, PreviewRingError>),
        Consumed,
    }

    async fn poll_oneshot<T>(slot: &Rc<RefCell<OneshotState<T>>>) -> Result<T, PreviewRingError> {
        let reader = Rc::clone(slot);
        poll_fn(move |cx| {
            let mut guard = reader.borrow_mut();
            match std::mem::replace(&mut *guard, OneshotState::Consumed) {
                OneshotState::Ready(val) => Poll::Ready(val),
                OneshotState::Pending(_) => {
                    *guard = OneshotState::Pending(Some(cx.waker().clone()));
                    Poll::Pending
                }
                OneshotState::Consumed => Poll::Ready(Err(PreviewRingError::IndexedDb(
                    "oneshot polled after completion".into(),
                ))),
            }
        })
        .await
    }

    fn oneshot_pair<T>() -> (
        Rc<RefCell<OneshotState<T>>>,
        impl std::future::Future<Output = Result<T, PreviewRingError>>,
    ) {
        let slot = Rc::new(RefCell::new(OneshotState::Pending(None)));
        let reader = Rc::clone(&slot);
        let fut = async move { poll_oneshot(&reader).await };
        (slot, fut)
    }

    fn resolve_oneshot<T>(slot: &Rc<RefCell<OneshotState<T>>>, val: Result<T, PreviewRingError>) {
        let waker = {
            let mut guard = slot.borrow_mut();
            match &mut *guard {
                OneshotState::Pending(w) => {
                    let waker = w.take();
                    *guard = OneshotState::Ready(val);
                    waker
                }
                OneshotState::Ready(_) | OneshotState::Consumed => None,
            }
        };
        if let Some(w) = waker {
            w.wake();
        }
    }

    type BlockedTimerSlot = Rc<RefCell<Option<(JsValue, Closure<dyn FnMut()>)>>>;

    fn clear_js_timeout(timer_id: &JsValue) {
        let global = js_sys::global();
        if let Ok(clear_val) = Reflect::get(&global, &JsValue::from_str("clearTimeout"))
            && let Ok(clear_fn) = clear_val.dyn_into::<Function>()
        {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort clearTimeout during guard cleanup"
            )]
            let _ = clear_fn.call1(&global, timer_id);
        }
    }

    fn schedule_js_timeout(ms: i32, cb: &Closure<dyn FnMut()>) -> Option<JsValue> {
        let global = js_sys::global();
        let set_fn = Reflect::get(&global, &JsValue::from_str("setTimeout"))
            .ok()
            .and_then(|v| v.dyn_into::<Function>().ok())?;
        set_fn
            .call2(
                &global,
                cb.as_ref().unchecked_ref(),
                &JsValue::from_f64(f64::from(ms)),
            )
            .ok()
    }

    struct OpenReqGuard {
        req: IdbOpenDbRequest,
        _on_upgrade: Closure<dyn FnMut(Event)>,
        _on_success: Closure<dyn FnMut(Event)>,
        _on_error: Closure<dyn FnMut(Event)>,
        _on_blocked: Closure<dyn FnMut(Event)>,
        blocked_timer: BlockedTimerSlot,
    }

    impl Drop for OpenReqGuard {
        fn drop(&mut self) {
            self.req.set_onupgradeneeded(None);
            self.req.set_onsuccess(None);
            self.req.set_onerror(None);
            self.req.set_onblocked(None);
            let taken = self
                .blocked_timer
                .try_borrow_mut()
                .ok()
                .and_then(|mut g| g.take());
            if let Some((tid, _)) = taken {
                clear_js_timeout(&tid);
            }
        }
    }

    struct ReqGuard {
        req: IdbRequest,
        _on_success: Closure<dyn FnMut(Event)>,
        _on_error: Closure<dyn FnMut(Event)>,
    }

    impl Drop for ReqGuard {
        fn drop(&mut self) {
            self.req.set_onsuccess(None);
            self.req.set_onerror(None);
        }
    }

    struct ObservedTx {
        tx: IdbTransaction,
        settled: bool,
        slot: Rc<RefCell<OneshotState<()>>>,
        _on_complete: Closure<dyn FnMut(Event)>,
        _on_abort: Closure<dyn FnMut(Event)>,
    }

    impl ObservedTx {
        fn new(tx: IdbTransaction) -> Self {
            let slot = Rc::new(RefCell::new(OneshotState::Pending(None)));
            let slot_ok = Rc::clone(&slot);
            let on_complete =
                Closure::<dyn FnMut(Event)>::new(move |_| resolve_oneshot(&slot_ok, Ok(())));
            let slot_err = Rc::clone(&slot);
            let on_abort = Closure::<dyn FnMut(Event)>::new(move |_| {
                resolve_oneshot(
                    &slot_err,
                    Err(PreviewRingError::IndexedDb("idb tx aborted".into())),
                );
            });
            tx.set_oncomplete(Some(on_complete.as_ref().unchecked_ref()));
            tx.set_onabort(Some(on_abort.as_ref().unchecked_ref()));
            Self {
                tx,
                settled: false,
                slot,
                _on_complete: on_complete,
                _on_abort: on_abort,
            }
        }

        fn tx(&self) -> &IdbTransaction {
            &self.tx
        }

        async fn finish(mut self) -> Result<(), PreviewRingError> {
            let res = poll_oneshot(&self.slot).await;
            self.settled = true;
            res
        }
    }

    impl Drop for ObservedTx {
        fn drop(&mut self) {
            self.tx.set_oncomplete(None);
            self.tx.set_onabort(None);
            if !self.settled {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "IDB abort throws if transaction already terminated"
                )]
                let _ = self.tx.abort();
            }
        }
    }

    struct WebLockCancelGuard {
        cancelled: Rc<Cell<bool>>,
        slot: Rc<RefCell<OneshotState<Option<Function>>>>,
        armed: bool,
    }

    impl Drop for WebLockCancelGuard {
        fn drop(&mut self) {
            if self.armed {
                self.cancelled.set(true);
                if let Ok(mut g) = self.slot.try_borrow_mut()
                    && let OneshotState::Ready(Ok(Some(releaser))) =
                        std::mem::replace(&mut *g, OneshotState::Consumed)
                {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "Drop cannot propagate Web Locks releaser JS exceptions"
                    )]
                    let _ = releaser.call0(&JsValue::UNDEFINED);
                }
            }
        }
    }

    struct PendingLockClosures {
        _on_grant: Closure<dyn FnMut(JsValue) -> Promise>,
        _on_reject: Closure<dyn FnMut(JsValue)>,
    }

    struct BestEffortWebLock {
        releaser: Function,
        _request: Promise,
    }

    impl Drop for BestEffortWebLock {
        fn drop(&mut self) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "Drop cannot propagate Web Locks releaser JS exceptions"
            )]
            let _ = self.releaser.call0(&JsValue::UNDEFINED);
        }
    }

    /// Acquires `spacekernel-push-preview-ring` strictly non-blocking (`ifAvailable: true`)
    /// so preview keyring maintenance never deadlocks if a Service Worker holds or races on it.
    async fn try_acquire_nonblocking_web_lock() -> Option<BestEffortWebLock> {
        let global = js_sys::global();
        let navigator = Reflect::get(&global, &JsValue::from_str("navigator")).ok()?;
        let locks = Reflect::get(&navigator, &JsValue::from_str("locks")).ok()?;
        if locks.is_null() || locks.is_undefined() {
            return None;
        }
        let request_fn = Reflect::get(&locks, &JsValue::from_str("request"))
            .and_then(|v| v.dyn_into::<Function>())
            .ok()?;
        let options = Object::new();
        Reflect::set(
            &options,
            &JsValue::from_str("mode"),
            &JsValue::from_str("exclusive"),
        )
        .ok()?;
        Reflect::set(
            &options,
            &JsValue::from_str("ifAvailable"),
            &JsValue::from_bool(true),
        )
        .ok()?;

        let (slot, fut) = oneshot_pair::<Option<Function>>();
        let cancelled = Rc::new(Cell::new(false));
        let mut cancel_guard = WebLockCancelGuard {
            cancelled: Rc::clone(&cancelled),
            slot: Rc::clone(&slot),
            armed: true,
        };

        let cb_slot = Rc::clone(&slot);
        let cb_cancelled = Rc::clone(&cancelled);
        let callback = Closure::once(move |lock: JsValue| -> Promise {
            if cb_cancelled.get() || lock.is_null() || lock.is_undefined() {
                resolve_oneshot(&cb_slot, Ok(None));
                return Promise::resolve(&JsValue::UNDEFINED);
            }
            Promise::new(&mut |resolve: Function, _reject: Function| {
                resolve_oneshot(&cb_slot, Ok(Some(resolve)));
            })
        });

        let lock_promise: Promise = request_fn
            .call3(
                &locks,
                &JsValue::from_str(PREVIEW_LOCK_NAME),
                &options,
                callback.as_ref().unchecked_ref(),
            )
            .and_then(|v| v.dyn_into::<Promise>())
            .ok()?;

        let rej_slot = Rc::clone(&slot);
        let on_reject = Closure::once(move |_err: JsValue| {
            resolve_oneshot(&rej_slot, Ok(None));
        });
        let settled = lock_promise.catch(&on_reject);

        let closures = PendingLockClosures {
            _on_grant: callback,
            _on_reject: on_reject,
        };
        wasm_bindgen_futures::spawn_local(async move {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "keeps JS lock callbacks alive until settlement"
            )]
            let _ = JsFuture::from(settled).await;
            drop(closures);
        });

        let releaser_opt = match fut.await {
            Ok(opt) => {
                cancel_guard.armed = false;
                opt
            }
            Err(_) => {
                cancel_guard.armed = false;
                None
            }
        };
        releaser_opt.map(|releaser| BestEffortWebLock {
            releaser,
            _request: lock_promise,
        })
    }

    fn web_subtle() -> Option<SubtleCrypto> {
        let global = js_sys::global();
        let crypto = Reflect::get(&global, &JsValue::from_str("crypto"))
            .and_then(|v| v.dyn_into::<Crypto>())
            .ok()?;
        Reflect::get(&crypto, &JsValue::from_str("subtle"))
            .and_then(|v| v.dyn_into::<SubtleCrypto>())
            .ok()
    }

    fn web_idb_factory() -> Option<IdbFactory> {
        let global = js_sys::global();
        Reflect::get(&global, &JsValue::from_str("indexedDB"))
            .and_then(|v| v.dyn_into::<IdbFactory>())
            .ok()
    }

    async fn open_preview_idb(factory: &IdbFactory) -> Result<DbCloseGuard, PreviewRingError> {
        let request: IdbOpenDbRequest = factory
            .open_with_u32(PREVIEW_DB_NAME, PREVIEW_DB_VERSION)
            .map_err(|_| PreviewRingError::IndexedDb("idb open failed".into()))?;
        let req_up = request.clone();
        let on_upgrade = Closure::<dyn FnMut(Event)>::new(move |_| {
            if let Ok(res) = req_up.result()
                && let Ok(db) = res.dyn_into::<IdbDatabase>()
            {
                let existing = db.object_store_names();
                for name in [STORE_META, STORE_ENTRIES, STORE_SEEN_PINS] {
                    if !existing.contains(name) {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "IDB onupgradeneeded callback returns ()"
                        )]
                        let _ = db.create_object_store(name);
                    }
                }
            }
        });
        request.set_onupgradeneeded(Some(on_upgrade.as_ref().unchecked_ref()));

        let (slot, fut) = oneshot_pair::<IdbDatabase>();
        let blocked_timer: BlockedTimerSlot = Rc::new(RefCell::new(None));
        let req_ok = request.clone();
        let slot_ok = Rc::clone(&slot);
        let timer_ok = Rc::clone(&blocked_timer);
        let on_success = Closure::<dyn FnMut(Event)>::new(move |_| {
            let taken = timer_ok.try_borrow_mut().ok().and_then(|mut g| g.take());
            if let Some((tid, _)) = taken {
                clear_js_timeout(&tid);
            }
            let res = req_ok
                .result()
                .and_then(|v| v.dyn_into::<IdbDatabase>())
                .map_err(|_| PreviewRingError::IndexedDb("idb open invalid result".into()));
            resolve_oneshot(&slot_ok, res);
        });
        let slot_err = Rc::clone(&slot);
        let timer_err = Rc::clone(&blocked_timer);
        let on_error = Closure::<dyn FnMut(Event)>::new(move |_| {
            let taken = timer_err.try_borrow_mut().ok().and_then(|mut g| g.take());
            if let Some((tid, _)) = taken {
                clear_js_timeout(&tid);
            }
            resolve_oneshot(
                &slot_err,
                Err(PreviewRingError::IndexedDb("idb open error".into())),
            );
        });
        let slot_blocked = Rc::clone(&slot);
        let timer_blocked = Rc::clone(&blocked_timer);
        let on_blocked = Closure::<dyn FnMut(Event)>::new(move |_| {
            let already_armed = timer_blocked
                .try_borrow()
                .map(|g| g.is_some())
                .unwrap_or(true);
            if already_armed {
                return;
            }
            let s = Rc::clone(&slot_blocked);
            let cb = Closure::<dyn FnMut()>::new(move || {
                resolve_oneshot(
                    &s,
                    Err(PreviewRingError::IndexedDb(
                        "preview ring IndexedDB open blocked".into(),
                    )),
                );
            });
            if let Some(tid) = schedule_js_timeout(IDB_BLOCKED_TIMEOUT_MS, &cb) {
                if let Ok(mut guard) = timer_blocked.try_borrow_mut()
                    && guard.is_none()
                {
                    *guard = Some((tid, cb));
                    return;
                }
                clear_js_timeout(&tid);
            } else {
                resolve_oneshot(
                    &slot_blocked,
                    Err(PreviewRingError::IndexedDb(
                        "preview ring IndexedDB open blocked".into(),
                    )),
                );
            }
        });
        request.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
        request.set_onerror(Some(on_error.as_ref().unchecked_ref()));
        request.set_onblocked(Some(on_blocked.as_ref().unchecked_ref()));

        let _guard = OpenReqGuard {
            req: request,
            _on_upgrade: on_upgrade,
            _on_success: on_success,
            _on_error: on_error,
            _on_blocked: on_blocked,
            blocked_timer,
        };
        let db = fut.await?;
        Ok(DbCloseGuard(db))
    }

    async fn await_req(req: IdbRequest) -> Result<JsValue, PreviewRingError> {
        let (slot, fut) = oneshot_pair::<JsValue>();
        let req_ok = req.clone();
        let slot_ok = Rc::clone(&slot);
        let on_success = Closure::<dyn FnMut(Event)>::new(move |_| {
            resolve_oneshot(
                &slot_ok,
                req_ok
                    .result()
                    .map_err(|_| PreviewRingError::IndexedDb("idb req result error".into())),
            );
        });
        let slot_err = Rc::clone(&slot);
        let on_error = Closure::<dyn FnMut(Event)>::new(move |_| {
            resolve_oneshot(
                &slot_err,
                Err(PreviewRingError::IndexedDb("idb req error".into())),
            );
        });
        req.set_onsuccess(Some(on_success.as_ref().unchecked_ref()));
        req.set_onerror(Some(on_error.as_ref().unchecked_ref()));
        let _guard = ReqGuard {
            req,
            _on_success: on_success,
            _on_error: on_error,
        };
        fut.await
    }

    async fn read_meta_state(
        db: &IdbDatabase,
    ) -> Result<(Option<VerifiedNonExtractableKek>, Option<String>), PreviewRingError> {
        let tx = db
            .transaction_with_str_and_mode(STORE_META, IdbTransactionMode::Readonly)
            .map_err(|_| PreviewRingError::IndexedDb("idb meta readonly tx failed".into()))?;
        let store = tx
            .object_store(STORE_META)
            .map_err(|_| PreviewRingError::IndexedDb("idb meta store missing".into()))?;
        let raw_kek = await_req(
            store
                .get(&JsValue::from_str(META_KEY_KEK_V1))
                .map_err(|_| PreviewRingError::IndexedDb("idb kek get failed".into()))?,
        )
        .await?;
        let raw_acct = await_req(
            store
                .get(&JsValue::from_str(META_KEY_ACCOUNT_ID))
                .map_err(|_| PreviewRingError::IndexedDb("idb account_id get failed".into()))?,
        )
        .await?;

        let kek = if !raw_kek.is_undefined() && !raw_kek.is_null() {
            raw_kek
                .dyn_into::<CryptoKey>()
                .ok()
                .and_then(|k| VerifiedNonExtractableKek::verify(k).ok())
        } else {
            None
        };
        let account_id = if !raw_acct.is_undefined() && !raw_acct.is_null() {
            raw_acct.as_string()
        } else {
            None
        };
        Ok((kek, account_id))
    }

    async fn generate_non_extractable_kek(
        subtle: &SubtleCrypto,
    ) -> Result<VerifiedNonExtractableKek, PreviewRingError> {
        let algo = AesKeyGenParams::new("AES-GCM", 256);
        let usages = Array::of2(&JsValue::from_str("encrypt"), &JsValue::from_str("decrypt"));
        let promise = subtle
            .generate_key_with_object(&algo, false, &usages)
            .map_err(|_| PreviewRingError::WebCrypto("SubtleCrypto generateKey failed".into()))?;
        let raw_kek = JsFuture::from(promise)
            .await
            .and_then(|v| v.dyn_into::<CryptoKey>())
            .map_err(|_| {
                PreviewRingError::WebCrypto("SubtleCrypto generateKey result invalid".into())
            })?;
        VerifiedNonExtractableKek::verify(raw_kek)
    }

    async fn wrap_entry(
        subtle: &SubtleCrypto,
        kek: &VerifiedNonExtractableKek,
        entry: &PushPreviewRingEntry,
    ) -> Result<(String, Object), PreviewRingError> {
        let mailbox_id_hex = encode_mailbox_id_hex(&entry.mailbox_id);
        let aad_bytes = build_entry_aad(&mailbox_id_hex)?;
        let plaintext = pack_preview_key_material(&entry.notify_aead_key, &entry.envelope_aad);

        let mut iv_bytes = [0u8; GCM_IV_LEN];
        getrandom::fill(&mut iv_bytes)
            .map_err(|e| PreviewRingError::WebCrypto(format!("iv csprng failed: {e}")))?;
        let iv_u8 = Uint8Array::from(&iv_bytes[..]);
        let pt_u8 = Uint8Array::from(&plaintext[..]);
        let aad_u8 = Uint8Array::from(aad_bytes.as_slice());

        let params = AesGcmParams::new("AES-GCM", &iv_u8);
        params.set_additional_data(&aad_u8);
        let enc_promise = subtle
            .encrypt_with_object_and_buffer_source(&params, kek.as_crypto_key(), &pt_u8)
            .map_err(|_| PreviewRingError::WebCrypto("SubtleCrypto encrypt call failed".into()));
        // Immediately wipe JS heap plaintext regardless of encrypt outcome.
        let _ = pt_u8.fill(0, 0, pt_u8.length());

        let ct_buf = JsFuture::from(enc_promise?)
            .await
            .and_then(|v| v.dyn_into::<ArrayBuffer>())
            .map_err(|_| PreviewRingError::WebCrypto("SubtleCrypto encrypt failed".into()))?;
        let ct_u8 = Uint8Array::new(&ct_buf);

        let record = Object::new();
        Reflect::set(&record, &JsValue::from_str("iv"), &iv_u8.into())
            .map_err(|_| PreviewRingError::WebCrypto("failed to set wrapped iv".into()))?;
        Reflect::set(&record, &JsValue::from_str("ciphertext"), &ct_u8.into())
            .map_err(|_| PreviewRingError::WebCrypto("failed to set wrapped ciphertext".into()))?;
        Ok((mailbox_id_hex, record))
    }

    async fn write_stores_atomic(
        db: &IdbDatabase,
        store_names: &[&str],
        submit: impl FnOnce(&IdbTransaction) -> Result<(), JsValue>,
    ) -> Result<(), PreviewRingError> {
        let stores = Array::new();
        for name in store_names {
            stores.push(&JsValue::from_str(name));
        }
        let tx = db
            .transaction_with_str_sequence_and_mode(&stores, IdbTransactionMode::Readwrite)
            .map_err(|_| PreviewRingError::IndexedDb("idb readwrite tx failed".into()))?;
        let observed = ObservedTx::new(tx);
        if submit(observed.tx()).is_err() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "idb abort may throw on already-settled transaction"
            )]
            let _ = observed.tx().abort();
            #[expect(
                clippy::let_underscore_must_use,
                reason = "returning submit failure after awaiting aborted transaction completion"
            )]
            let _ = observed.finish().await;
            return Err(PreviewRingError::IndexedDb("idb submit failed".into()));
        }
        observed.finish().await
    }

    async fn wipe_db_locked() -> Result<(), PreviewRingError> {
        let Some(factory) = web_idb_factory() else {
            return Ok(());
        };
        let _web_lock = try_acquire_nonblocking_web_lock().await;
        let db_guard = open_preview_idb(&factory).await?;
        write_stores_atomic(
            &db_guard.0,
            &[STORE_META, STORE_ENTRIES, STORE_SEEN_PINS],
            |tx| {
                let meta = tx.object_store(STORE_META)?;
                let entries = tx.object_store(STORE_ENTRIES)?;
                let seen = tx.object_store(STORE_SEEN_PINS)?;
                let _ = entries.clear()?;
                let _ = meta.delete(&JsValue::from_str(META_KEY_KEK_V1))?;
                let _ = meta.delete(&JsValue::from_str(META_KEY_ACCOUNT_ID))?;
                let _ = seen.clear()?;
                Ok(())
            },
        )
        .await
    }

    async fn wipe_db_if_current(
        expected_gen: u64,
        expected_node_id: Option<u64>,
    ) -> Result<(), PreviewRingError> {
        if !super::is_planned_action_current(expected_gen, expected_node_id) {
            return Ok(());
        }
        wipe_db_locked().await
    }

    async fn sync_node_locked(node_id: u64, expected_gen: u64) -> Result<(), PreviewRingError> {
        if !super::is_planned_action_current(expected_gen, Some(node_id)) {
            return Ok(());
        }
        let status = match host::node_status(node_id).await {
            Ok(st) => st,
            Err(_) => return wipe_db_if_current(expected_gen, Some(node_id)).await,
        };
        let account_binding = match status.identity {
            NodeIdentityState::Unlocked { user_hex, .. } => format!("user:{user_hex}"),
            NodeIdentityState::Uninitialized | NodeIdentityState::Locked => {
                return wipe_db_if_current(expected_gen, Some(node_id)).await;
            }
        };

        let client_status = match host::push_get_client_status(node_id).await {
            Ok(st) => st,
            Err(_) => return wipe_db_if_current(expected_gen, Some(node_id)).await,
        };
        if !client_status.enabled || !client_status.preview_enabled {
            return wipe_db_if_current(expected_gen, Some(node_id)).await;
        }

        let entries = match host::collect_push_preview_ring_entries(node_id).await {
            Ok(list) => list,
            Err(_) => return wipe_db_if_current(expected_gen, Some(node_id)).await,
        };
        if !super::is_planned_action_current(expected_gen, Some(node_id)) {
            return Ok(());
        }

        let (Some(factory), Some(subtle)) = (web_idb_factory(), web_subtle()) else {
            return Ok(());
        };
        let _web_lock = try_acquire_nonblocking_web_lock().await;
        if !super::is_planned_action_current(expected_gen, Some(node_id)) {
            return Ok(());
        }
        let db_guard = open_preview_idb(&factory).await?;

        let (existing_kek, existing_acct) = read_meta_state(&db_guard.0).await?;
        let account_switched = existing_acct.as_deref() != Some(account_binding.as_str());
        if account_switched {
            if !super::is_planned_action_current(expected_gen, Some(node_id)) {
                return Ok(());
            }
            // Single-active-account invariant: clear entries and seen pins before generating
            // or binding a new KEK for a different account.
            write_stores_atomic(
                &db_guard.0,
                &[STORE_META, STORE_ENTRIES, STORE_SEEN_PINS],
                |tx| {
                    let meta = tx.object_store(STORE_META)?;
                    let entries_store = tx.object_store(STORE_ENTRIES)?;
                    let seen_store = tx.object_store(STORE_SEEN_PINS)?;
                    let _ = entries_store.clear()?;
                    let _ = seen_store.clear()?;
                    let _ = meta.delete(&JsValue::from_str(META_KEY_KEK_V1))?;
                    let _ = meta.delete(&JsValue::from_str(META_KEY_ACCOUNT_ID))?;
                    Ok(())
                },
            )
            .await?;
        }

        let kek = match (account_switched, existing_kek) {
            (false, Some(valid)) => valid,
            _ => generate_non_extractable_kek(&subtle).await?,
        };

        let mut wrapped = Vec::with_capacity(entries.len());
        for entry in &entries {
            wrapped.push(wrap_entry(&subtle, &kek, entry).await?);
        }

        if !super::is_planned_action_current(expected_gen, Some(node_id)) {
            return Ok(());
        }

        let kek_js: JsValue = kek.as_crypto_key().clone().into();
        let acct_js = JsValue::from_str(&account_binding);
        write_stores_atomic(&db_guard.0, &[STORE_META, STORE_ENTRIES], move |tx| {
            let meta = tx.object_store(STORE_META)?;
            let entries_store = tx.object_store(STORE_ENTRIES)?;
            let _ = meta.put_with_key(&kek_js, &JsValue::from_str(META_KEY_KEK_V1))?;
            let _ = meta.put_with_key(&acct_js, &JsValue::from_str(META_KEY_ACCOUNT_ID))?;
            let _ = entries_store.clear()?;
            for (mailbox_hex, record) in wrapped {
                let _ =
                    entries_store.put_with_key(&record.into(), &JsValue::from_str(&mailbox_hex))?;
            }
            Ok(())
        })
        .await
    }

    pub(crate) async fn apply_planned_action(planned: super::PlannedPreviewAction) {
        let _guard = ring_gate().lock().await;
        if !super::is_planned_action_current(planned.generation, planned.expected_node_id) {
            return;
        }
        match planned.action {
            PreviewLifecycleAction::Wipe => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort isolated preview ring wipe on lifecycle teardown"
                )]
                let _ = wipe_db_locked().await;
            }
            PreviewLifecycleAction::SyncNode(node_id) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort isolated preview ring sync must not break host commands"
                )]
                let _ = sync_node_locked(node_id, planned.generation).await;
            }
            PreviewLifecycleAction::WipeThenSyncNode(node_id) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort wipe before switching active account preview ring"
                )]
                let _ = wipe_db_locked().await;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort isolated preview ring sync after account switch"
                )]
                let _ = sync_node_locked(node_id, planned.generation).await;
            }
        }
    }
}

#[cfg(target_arch = "wasm32")]
pub(crate) async fn apply_planned_action(planned: PlannedPreviewAction) {
    Box::pin(wasm_impl::apply_planned_action(planned)).await;
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) async fn apply_planned_action(_planned: PlannedPreviewAction) {}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn key_material_pack_unpack_and_aad_are_canonical() {
        let mailbox = [0xab; 32];
        let hex_id = encode_mailbox_id_hex(&mailbox);
        assert_eq!(hex_id.len(), 64);
        assert!(is_valid_mailbox_id_hex(&hex_id));
        assert!(!is_valid_mailbox_id_hex(&hex_id.to_ascii_uppercase()));
        assert!(!is_valid_mailbox_id_hex("abcd"));

        let aad = build_entry_aad(&hex_id).expect("valid aad");
        assert_eq!(
            aad,
            format!("spacekernel-push-preview:v1:{hex_id}").into_bytes()
        );
        assert_eq!(
            build_entry_aad("not-hex"),
            Err(PreviewRingError::InvalidMailboxIdHex)
        );

        let key = [0x11; 32];
        let env_aad = [0x22; 32];
        let packed = pack_preview_key_material(&key, &env_aad);
        assert_eq!(packed.len(), 64);
        assert_eq!(&packed[..32], &key);
        assert_eq!(&packed[32..], &env_aad);

        let (unpacked_key, unpacked_aad) =
            unpack_preview_key_material(&packed[..]).expect("unpack");
        assert_eq!(&*unpacked_key, &key);
        assert_eq!(unpacked_aad, env_aad);

        assert_eq!(
            unpack_preview_key_material(&[0u8; 63]),
            Err(PreviewRingError::InvalidPlaintextLength)
        );
        assert_eq!(
            unpack_preview_key_material(&[0u8; 65]),
            Err(PreviewRingError::InvalidPlaintextLength)
        );
    }

    fn plan_single(
        command: &str,
        params: Option<&Value>,
        result: Option<&Value>,
    ) -> Option<PreviewLifecycleAction> {
        let mut ownership = PreviewRingOwnership::default();
        let meta = params
            .map(PreviewCommandMeta::from_params)
            .unwrap_or_default();
        ownership
            .plan_command(command, ownership.generation, &meta, result)
            .map(|planned| planned.action)
    }

    #[test]
    fn lifecycle_classifier_covers_sync_and_wipe_transitions() {
        let node_params = json!({ "nodeId": 42 });
        let ok_res = json!({ "enabled": true });
        for cmd in [
            "push_set_preferences",
            "push_set_muted_domain",
            "push_update_device_subscription",
            "push_trigger_sync",
            "push_set_custom_agent",
            "push_clear_custom_agent",
            "unlock_node",
            "create_node_identity",
            "recover_node_identity",
            "commit_create_space",
            "claim_invitation",
            "remove_space",
        ] {
            assert_eq!(
                plan_single(cmd, Some(&node_params), Some(&ok_res)),
                Some(PreviewLifecycleAction::SyncNode(42)),
                "command {cmd} should trigger SyncNode"
            );
            assert_eq!(
                plan_single(cmd, Some(&node_params), None),
                None,
                "failed command {cmd} should not sync"
            );
        }

        // Exact `host_dispatch` wire shape for `open_node`: bare u64 integer.
        assert_eq!(
            plan_single("open_node", Some(&json!({})), Some(&json!(7))),
            Some(PreviewLifecycleAction::SyncNode(7))
        );
        assert_eq!(plan_single("open_node", Some(&json!({})), None), None);

        // Exact `host_dispatch` wire shape for `set_active_account`: bare accountId string.
        assert_eq!(
            plan_single("set_active_account", None, Some(&json!("acct-2"))),
            Some(PreviewLifecycleAction::Wipe)
        );

        for wipe_cmd in [
            "close_node",
            "close_accounts_workspace",
            "lock",
            "lock_node",
            "set_active_account",
        ] {
            assert_eq!(
                plan_single(wipe_cmd, Some(&node_params), Some(&json!(null))),
                Some(PreviewLifecycleAction::Wipe),
                "command {wipe_cmd} must wipe immediately"
            );
            assert_eq!(
                plan_single(wipe_cmd, Some(&node_params), None),
                Some(PreviewLifecycleAction::Wipe),
                "command {wipe_cmd} must wipe even if command returned error"
            );
        }

        // Exact `AccountsWorkspace` wire shape (`open_accounts_workspace`, `remove_account`).
        let ws_open = json!({
            "rootDir": "/data",
            "activeAccountId": "acct-2",
            "accounts": [
                { "accountId": "acct-1", "nodeState": { "kind": "closed" }, "createdAtMs": 1 },
                { "accountId": "acct-2", "nodeState": { "kind": "open", "nodeId": 99 }, "createdAtMs": 2 }
            ]
        });
        assert_eq!(
            plan_single("open_accounts_workspace", None, Some(&ws_open)),
            Some(PreviewLifecycleAction::SyncNode(99))
        );
        assert_eq!(
            plan_single("remove_account", None, Some(&ws_open)),
            Some(PreviewLifecycleAction::WipeThenSyncNode(99))
        );

        let ws_closed = json!({
            "rootDir": "/data",
            "activeAccountId": "acct-1",
            "accounts": [
                { "accountId": "acct-1", "nodeState": { "kind": "closed" }, "createdAtMs": 1 }
            ]
        });
        assert_eq!(
            plan_single("open_accounts_workspace", None, Some(&ws_closed)),
            Some(PreviewLifecycleAction::Wipe)
        );
        assert_eq!(
            plan_single("remove_account", None, Some(&ws_closed)),
            Some(PreviewLifecycleAction::Wipe)
        );
        assert_eq!(
            plan_single("remove_account", None, None),
            Some(PreviewLifecycleAction::Wipe)
        );

        // Exact `AccountSessionInfo` wire shape (`reopen_account`, `create_account_slot`).
        let session_open = json!({
            "accountId": "acct-2",
            "label": "Work",
            "identity": null,
            "nodeState": { "kind": "open", "nodeId": 55 },
            "createdAtMs": 2
        });
        let session_closed = json!({
            "accountId": "acct-2",
            "label": "Work",
            "identity": null,
            "nodeState": { "kind": "closed" },
            "createdAtMs": 2
        });
        assert_eq!(
            plan_single("reopen_account", None, Some(&session_open)),
            Some(PreviewLifecycleAction::WipeThenSyncNode(55))
        );
        assert_eq!(
            plan_single("reopen_account", None, Some(&session_closed)),
            Some(PreviewLifecycleAction::Wipe)
        );
        assert_eq!(
            plan_single("reopen_account", None, None),
            Some(PreviewLifecycleAction::Wipe)
        );
        // `create_account_slot` does NOT switch active account yet, so active keyring stays intact.
        assert_eq!(
            plan_single("create_account_slot", None, Some(&session_open)),
            None
        );
        assert_eq!(
            plan_single("create_account_slot", None, Some(&session_closed)),
            None
        );

        // Exact `EnrolleePairingInfo` / `Option<EnrolleePairingInfo>` wire shapes.
        let pairing_enrolled = json!({
            "ceremonyHex": "aa",
            "phase": "enrolled",
            "userHex": "bb",
            "deviceHex": "cc"
        });
        let pairing_verified = json!({
            "ceremonyHex": "aa",
            "phase": "approverVerified",
            "userHex": "bb",
            "deviceHex": "cc"
        });
        for cmd in ["enrollee_pairing_status", "join_pairing"] {
            assert_eq!(
                plan_single(cmd, Some(&node_params), Some(&pairing_enrolled)),
                Some(PreviewLifecycleAction::SyncNode(42))
            );
            assert_eq!(
                plan_single(cmd, Some(&node_params), Some(&pairing_verified)),
                None
            );
            assert_eq!(
                plan_single(cmd, Some(&node_params), Some(&json!(null))),
                None
            );
        }

        assert_eq!(
            plan_single("node_status", Some(&node_params), Some(&ok_res)),
            None
        );
    }

    #[test]
    fn ownership_fencing_blocks_inactive_accounts_and_stale_in_flight_commands() {
        use space_os::runtime_services::model::WatchEvent;

        let mut ownership = PreviewRingOwnership::default();
        let ws_acct1 = json!({
            "rootDir": "/data",
            "activeAccountId": "acct-1",
            "accounts": [
                { "accountId": "acct-1", "nodeState": { "kind": "open", "nodeId": 10 }, "createdAtMs": 1 },
                { "accountId": "acct-2", "nodeState": { "kind": "open", "nodeId": 20 }, "createdAtMs": 2 }
            ]
        });
        let p1 = ownership
            .plan_command(
                "open_accounts_workspace",
                ownership.generation,
                &PreviewCommandMeta::default(),
                Some(&ws_acct1),
            )
            .expect("open workspace selects acct-1/node 10");
        assert_eq!(p1.action, PreviewLifecycleAction::SyncNode(10));
        assert!(ownership.is_current(p1.generation, Some(10)));

        // Slow command started on acct-1 (node 10) at gen 1 before switching to acct-2.
        let in_flight_start_gen = ownership.generation;

        // Background watch batch from inactive acct-2 (node 20) MUST be ignored.
        let space_batch = WatchBatch {
            events: vec![WatchEvent {
                cursor: 1,
                kind: WatchEventKind::SpaceChanged,
                domain_hex: None,
                space_hex: None,
                resource_hex: None,
                detail: String::new(),
            }],
            service_events: Vec::new(),
            service_directives: Vec::new(),
            fs_watch_events: Vec::new(),
            next_cursor: 2,
            lagged: false,
            fault: None,
        };
        assert_eq!(ownership.plan_watch_batch(20, &space_batch), None);
        assert!(ownership.plan_watch_batch(10, &space_batch).is_some());

        // Reopening inactive acct-2 or closing inactive node 20 MUST NOT wipe acct-1.
        let inactive_reopen = json!({
            "accountId": "acct-2",
            "nodeState": { "kind": "open", "nodeId": 25 }
        });
        assert_eq!(
            ownership.plan_command(
                "reopen_account",
                ownership.generation,
                &PreviewCommandMeta {
                    node_id: None,
                    account_id: Some("acct-2".to_owned()),
                },
                Some(&inactive_reopen),
            ),
            None
        );
        assert_eq!(
            ownership.plan_command(
                "close_node",
                ownership.generation,
                &PreviewCommandMeta {
                    node_id: Some(20),
                    account_id: None,
                },
                Some(&json!(null)),
            ),
            None
        );

        // Removing inactive acct-2 while acct-1 stays active MUST NOT wipe acct-1.
        assert_eq!(
            ownership.plan_command(
                "remove_account",
                ownership.generation,
                &PreviewCommandMeta {
                    node_id: None,
                    account_id: Some("acct-2".to_owned()),
                },
                Some(&ws_acct1),
            ),
            None
        );

        // Switch active account to acct-2: wipes immediately and invalidates in-flight node 10 work.
        let p_switch = ownership
            .plan_command(
                "set_active_account",
                ownership.generation,
                &PreviewCommandMeta {
                    node_id: None,
                    account_id: Some("acct-2".to_owned()),
                },
                Some(&json!("acct-2")),
            )
            .expect("switch wipes");
        assert_eq!(p_switch.action, PreviewLifecycleAction::Wipe);
        assert!(!ownership.is_current(p1.generation, Some(10)));

        // Stale in-flight command on node 10 finishing after switch MUST NOT resurrect acct-1 keys.
        assert_eq!(
            ownership.plan_command(
                "push_trigger_sync",
                in_flight_start_gen,
                &PreviewCommandMeta {
                    node_id: Some(10),
                    account_id: None,
                },
                Some(&json!({ "enabled": true })),
            ),
            None
        );
        // Even a fresh command on node 10 during the gap before open_accounts_workspace MUST NOT sync.
        assert_eq!(
            ownership.plan_command(
                "push_set_preferences",
                ownership.generation,
                &PreviewCommandMeta {
                    node_id: Some(10),
                    account_id: None,
                },
                Some(&json!({ "enabled": true })),
            ),
            None
        );

        // Open workspace with acct-2 active -> node 20 becomes authoritative, node 10 stays blocked.
        let ws_acct2 = json!({
            "rootDir": "/data",
            "activeAccountId": "acct-2",
            "accounts": [
                { "accountId": "acct-1", "nodeState": { "kind": "open", "nodeId": 10 }, "createdAtMs": 1 },
                { "accountId": "acct-2", "nodeState": { "kind": "open", "nodeId": 20 }, "createdAtMs": 2 }
            ]
        });
        let p2 = ownership
            .plan_command(
                "open_accounts_workspace",
                ownership.generation,
                &PreviewCommandMeta::default(),
                Some(&ws_acct2),
            )
            .expect("workspace activates node 20");
        assert_eq!(p2.action, PreviewLifecycleAction::SyncNode(20));
        assert!(ownership.is_current(p2.generation, Some(20)));
        assert!(!ownership.is_current(p2.generation, Some(10)));

        // Background watch batch from still-open old node 10 (including LocalRetired) MUST NOT touch acct-2.
        let retired_batch = WatchBatch {
            events: vec![WatchEvent {
                cursor: 3,
                kind: WatchEventKind::LocalRetired,
                domain_hex: None,
                space_hex: None,
                resource_hex: None,
                detail: String::new(),
            }],
            ..space_batch
        };
        assert_eq!(ownership.plan_watch_batch(10, &retired_batch), None);
        let p_retire_active = ownership
            .plan_watch_batch(20, &retired_batch)
            .expect("active node retirement wipes");
        assert_eq!(p_retire_active.action, PreviewLifecycleAction::Wipe);
        assert_eq!(p_retire_active.expected_node_id, Some(20));
    }

    #[test]
    fn watch_batch_classifier_handles_lagged_host_space_and_retirement() {
        use space_os::runtime_services::model::WatchEvent;

        let empty_batch = WatchBatch {
            events: Vec::new(),
            service_events: Vec::new(),
            service_directives: Vec::new(),
            fs_watch_events: Vec::new(),
            next_cursor: 1,
            lagged: false,
            fault: None,
        };
        assert_eq!(classify_watch_batch_action(12, &empty_batch), None);

        let lagged_batch = WatchBatch {
            lagged: true,
            ..empty_batch.clone()
        };
        assert_eq!(
            classify_watch_batch_action(12, &lagged_batch),
            Some(PreviewLifecycleAction::SyncNode(12))
        );

        let host_changed = WatchBatch {
            events: vec![WatchEvent {
                cursor: 2,
                kind: WatchEventKind::HostChanged,
                domain_hex: None,
                space_hex: None,
                resource_hex: None,
                detail: "push_preferences".to_owned(),
            }],
            ..empty_batch.clone()
        };
        assert_eq!(
            classify_watch_batch_action(12, &host_changed),
            Some(PreviewLifecycleAction::SyncNode(12))
        );

        let retired_and_lagged = WatchBatch {
            events: vec![WatchEvent {
                cursor: 3,
                kind: WatchEventKind::LocalRetired,
                domain_hex: None,
                space_hex: None,
                resource_hex: None,
                detail: String::new(),
            }],
            lagged: true,
            ..empty_batch
        };
        assert_eq!(
            classify_watch_batch_action(12, &retired_and_lagged),
            Some(PreviewLifecycleAction::Wipe)
        );
    }
}
