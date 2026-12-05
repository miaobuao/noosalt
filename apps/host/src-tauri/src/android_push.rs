//! Android native push preview decryption, independent sealed preview keyring,
//! and host lifecycle / JNI bridge helpers.
//!
//! All binary keyring encoding/decoding, fixed-bucket push frame unpacking, AEAD
//! decryption, route validation, atomic file I/O, and lifecycle routing logic are
//! pure Rust and platform-independent so desktop CI exercises the exact Android
//! production code paths.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use blind_push::{
    HintKind, NotificationHintV1, PushFrameV1, decrypt_stripped_notify_hint, validate_route_ref,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use space_os::runtime_services::host;
#[cfg(target_os = "android")]
use space_os::runtime_services::model::NodeIdentityState;
use space_os::runtime_services::model::{PushDeviceTargetInput, PushPreviewRingEntry};
use tauri::{AppHandle, Emitter};
use zeroize::Zeroizing;

/// Filename of the independent Android preview keyring inside `<app_files_dir>`.
pub const PUSH_PREVIEW_RING_FILENAME: &str = "push_preview_ring_v1.bin";
/// Android Keystore AES-256-GCM alias protecting [`PUSH_PREVIEW_RING_FILENAME`].
pub const PUSH_PREVIEW_KEYSTORE_ALIAS: &str = "spacekernel_push_preview_v1";
/// Associated data bound to the Android Keystore AES-256-GCM preview keyring blob.
pub const PUSH_PREVIEW_RING_AAD: &[u8] = b"spacekernel-android-push-preview-ring-v1";
/// Binary magic header (`SKPR`) for the plaintext preview keyring format.
pub const PUSH_PREVIEW_RING_MAGIC: &[u8; 4] = b"SKPR";
/// Binary schema version for the plaintext preview keyring format.
pub const PUSH_PREVIEW_RING_VERSION: u8 = 1;
/// Header size: `magic(4) + version(1) + account_id_hash(32) + entry_count_be(4)`.
pub const PUSH_PREVIEW_RING_HEADER_BYTES: usize = 4 + 1 + 32 + 4;
/// Fixed entry size: `mailbox_id(32) + notify_aead_key(32) + envelope_aad(32)`.
pub const PUSH_PREVIEW_RING_ENTRY_BYTES: usize = 32 + 32 + 32;
/// Maximum number of preview ring entries permitted in one file.
pub const MAX_PUSH_PREVIEW_RING_ENTRIES: usize = 4_096;
/// Maximum encoded plaintext keyring size in bytes.
pub const MAX_PUSH_PREVIEW_RING_PLAINTEXT_BYTES: usize =
    PUSH_PREVIEW_RING_HEADER_BYTES + MAX_PUSH_PREVIEW_RING_ENTRIES * PUSH_PREVIEW_RING_ENTRY_BYTES;
/// AndroidKeyStore AES-GCM IV length in bytes.
pub const ANDROID_GCM_IV_BYTES: usize = 12;
/// AndroidKeyStore AES-GCM authentication tag length in bytes.
pub const ANDROID_GCM_TAG_BYTES: usize = 16;
/// Maximum on-disk sealed keyring blob size (`iv + plaintext + gcm_tag`).
pub const MAX_SEALED_PREVIEW_RING_BYTES: usize =
    ANDROID_GCM_IV_BYTES + MAX_PUSH_PREVIEW_RING_PLAINTEXT_BYTES + ANDROID_GCM_TAG_BYTES;

const ACCOUNT_HASH_DOMAIN_SEP: &[u8] = b"spacekernel-android-push-account-v1:";
const MAX_DISTRIBUTOR_PACKAGE_BYTES: usize = 256;
const P256_UNCOMPRESSED_KEY_BYTES: usize = 65;

/// Single mailbox decryption entry stored inside the independent Android preview keyring.
#[derive(Clone, Eq, PartialEq)]
pub struct PreviewRingEntry {
    pub mailbox_id: [u8; 32],
    pub notify_aead_key: Zeroizing<[u8; 32]>,
    pub envelope_aad: [u8; 32],
}

impl PreviewRingEntry {
    pub fn from_host_entry(entry: &PushPreviewRingEntry) -> Self {
        let mut notify_aead_key = Zeroizing::new([0u8; 32]);
        notify_aead_key.copy_from_slice(entry.notify_aead_key.as_slice());
        Self {
            mailbox_id: entry.mailbox_id,
            notify_aead_key,
            envelope_aad: entry.envelope_aad,
        }
    }
}

impl fmt::Debug for PreviewRingEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreviewRingEntry")
            .field("mailbox_id", &hex::encode(self.mailbox_id))
            .field("notify_aead_key", &"[REDACTED]")
            .field("envelope_aad", &hex::encode(self.envelope_aad))
            .finish()
    }
}

/// Decoded independent Android preview keyring.
#[derive(Clone, Eq, PartialEq)]
pub struct DecodedPreviewRing {
    pub account_id_hash: [u8; 32],
    pub entries: Vec<PreviewRingEntry>,
}

impl fmt::Debug for DecodedPreviewRing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DecodedPreviewRing")
            .field("account_id_hash", &hex::encode(self.account_id_hash))
            .field("entry_count", &self.entries.len())
            .finish()
    }
}

/// Structured errors for preview keyring encoding, decoding, and file I/O.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PreviewRingError {
    InvalidMagic,
    UnsupportedVersion,
    Truncated,
    TrailingBytes,
    TooManyEntries,
    AccountMismatch,
    InvalidSealedBlob,
    UnsafeFilePermissions,
    Io(String),
    Keystore(String),
}

impl fmt::Display for PreviewRingError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidMagic => f.write_str("invalid preview ring header magic"),
            Self::UnsupportedVersion => f.write_str("unsupported preview ring version"),
            Self::Truncated => f.write_str("truncated preview ring payload"),
            Self::TrailingBytes => f.write_str("unexpected trailing bytes in preview ring"),
            Self::TooManyEntries => f.write_str("preview ring entry count exceeds limit"),
            Self::AccountMismatch => f.write_str("preview ring account hash mismatch"),
            Self::InvalidSealedBlob => f.write_str("invalid sealed preview ring blob"),
            Self::UnsafeFilePermissions => {
                f.write_str("preview ring file has unsafe type or permissions")
            }
            Self::Io(msg) => write!(f, "preview ring I/O error: {msg}"),
            Self::Keystore(msg) => write!(f, "preview ring keystore error: {msg}"),
        }
    }
}

impl std::error::Error for PreviewRingError {}

/// JSON payload returned by the stateless Android push hint decryptor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum AndroidPushDecryptResult {
    #[serde(rename_all = "camelCase")]
    Hint {
        hint_id_hex: String,
        title: String,
        body: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        route_ref: Option<String>,
        pin_id_hex: String,
    },
    #[serde(rename_all = "camelCase")]
    Tickle { pin_id_hex: String },
}

/// Non-secret metadata for an installed Android push distributor app.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidDistributorInfo {
    pub package_name: String,
    pub display_name: String,
}

/// Non-secret status returned by `android_push_list_distributors`.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidPushDistributorsStatus {
    pub supported: bool,
    pub distributors: Vec<AndroidDistributorInfo>,
    pub selected_distributor: Option<String>,
    pub has_notification_permission: bool,
    pub ignoring_battery_optimizations: bool,
    pub has_cached_endpoint: bool,
}

/// Non-secret action outcome returned by Android push control commands.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidPushActionResult {
    pub supported: bool,
    pub ok: bool,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

/// Non-secret permission check/request outcome for Android notifications.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AndroidPushPermissionResult {
    pub supported: bool,
    pub granted: bool,
    pub status: String,
}

/// Lifecycle side effect triggered after a host command succeeds.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AndroidPushCommandEffect {
    None,
    SyncNode(u64),
    WipeRing,
    SyncForegroundService(bool),
    SyncWorkspace {
        wipe_first: bool,
        active_node_id: Option<u64>,
        foreground_sync_enabled: Option<bool>,
    },
}

/// Computes the domain-separated 32-byte account identifier hash embedded in the
/// preview keyring header.
pub fn compute_account_id_hash(account_identity: &str) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(ACCOUNT_HASH_DOMAIN_SEP);
    hasher.update(account_identity.as_bytes());
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

/// Encodes the versioned plaintext preview keyring binary payload:
/// `[magic "SKPR"(4B), version=1(u8), account_id_hash(32B), entry_count_be(u32), entries...]`.
pub fn encode_preview_ring(
    account_id_hash: [u8; 32],
    entries: &[PreviewRingEntry],
) -> Result<Zeroizing<Vec<u8>>, PreviewRingError> {
    if entries.len() > MAX_PUSH_PREVIEW_RING_ENTRIES {
        return Err(PreviewRingError::TooManyEntries);
    }
    let entry_count = u32::try_from(entries.len()).map_err(|_| PreviewRingError::TooManyEntries)?;
    let entries_bytes = entries
        .len()
        .checked_mul(PUSH_PREVIEW_RING_ENTRY_BYTES)
        .ok_or(PreviewRingError::TooManyEntries)?;
    let total_bytes = PUSH_PREVIEW_RING_HEADER_BYTES
        .checked_add(entries_bytes)
        .filter(|n| *n <= MAX_PUSH_PREVIEW_RING_PLAINTEXT_BYTES)
        .ok_or(PreviewRingError::TooManyEntries)?;

    let mut buf = Zeroizing::new(Vec::with_capacity(total_bytes));
    buf.extend_from_slice(PUSH_PREVIEW_RING_MAGIC);
    buf.push(PUSH_PREVIEW_RING_VERSION);
    buf.extend_from_slice(&account_id_hash);
    buf.extend_from_slice(&entry_count.to_be_bytes());
    for entry in entries {
        buf.extend_from_slice(&entry.mailbox_id);
        buf.extend_from_slice(entry.notify_aead_key.as_slice());
        buf.extend_from_slice(&entry.envelope_aad);
    }
    Ok(buf)
}

/// Strictly decodes and validates a plaintext preview keyring payload.
pub fn decode_preview_ring(plaintext: &[u8]) -> Result<DecodedPreviewRing, PreviewRingError> {
    if plaintext.len() < PUSH_PREVIEW_RING_HEADER_BYTES {
        return Err(PreviewRingError::Truncated);
    }
    if plaintext.len() > MAX_PUSH_PREVIEW_RING_PLAINTEXT_BYTES {
        return Err(PreviewRingError::TooManyEntries);
    }
    if &plaintext[0..4] != PUSH_PREVIEW_RING_MAGIC {
        return Err(PreviewRingError::InvalidMagic);
    }
    if plaintext[4] != PUSH_PREVIEW_RING_VERSION {
        return Err(PreviewRingError::UnsupportedVersion);
    }
    let account_id_hash: [u8; 32] = plaintext[5..37]
        .try_into()
        .map_err(|_| PreviewRingError::Truncated)?;
    let count_raw =
        u32::from_be_bytes([plaintext[37], plaintext[38], plaintext[39], plaintext[40]]);
    let entry_count = usize::try_from(count_raw).map_err(|_| PreviewRingError::TooManyEntries)?;
    if entry_count > MAX_PUSH_PREVIEW_RING_ENTRIES {
        return Err(PreviewRingError::TooManyEntries);
    }
    let expected_entries_bytes = entry_count
        .checked_mul(PUSH_PREVIEW_RING_ENTRY_BYTES)
        .ok_or(PreviewRingError::TooManyEntries)?;
    let expected_total = PUSH_PREVIEW_RING_HEADER_BYTES
        .checked_add(expected_entries_bytes)
        .ok_or(PreviewRingError::TooManyEntries)?;
    if plaintext.len() < expected_total {
        return Err(PreviewRingError::Truncated);
    }
    if plaintext.len() > expected_total {
        return Err(PreviewRingError::TrailingBytes);
    }

    let mut entries = Vec::with_capacity(entry_count);
    let mut offset = PUSH_PREVIEW_RING_HEADER_BYTES;
    for _ in 0..entry_count {
        let mailbox_id: [u8; 32] = plaintext[offset..offset + 32]
            .try_into()
            .map_err(|_| PreviewRingError::Truncated)?;
        let mut notify_aead_key = Zeroizing::new([0u8; 32]);
        let key_slice = plaintext
            .get(offset + 32..offset + 64)
            .ok_or(PreviewRingError::Truncated)?;
        notify_aead_key.copy_from_slice(key_slice);
        let envelope_aad: [u8; 32] = plaintext[offset + 64..offset + 96]
            .try_into()
            .map_err(|_| PreviewRingError::Truncated)?;
        entries.push(PreviewRingEntry {
            mailbox_id,
            notify_aead_key,
            envelope_aad,
        });
        offset = offset.saturating_add(PUSH_PREVIEW_RING_ENTRY_BYTES);
    }
    Ok(DecodedPreviewRing {
        account_id_hash,
        entries,
    })
}

/// Decodes a preview keyring and optionally enforces that its embedded `account_id_hash`
/// matches `expected_account_id_hash`.
pub fn decode_preview_ring_for_account(
    plaintext: &[u8],
    expected_account_id_hash: Option<&[u8; 32]>,
) -> Result<DecodedPreviewRing, PreviewRingError> {
    let decoded = decode_preview_ring(plaintext)?;
    if let Some(expected) = expected_account_id_hash
        && !ct_eq_32(&decoded.account_id_hash, expected)
    {
        return Err(PreviewRingError::AccountMismatch);
    }
    Ok(decoded)
}

/// Splits an `AndroidKeystoreHelper.encrypt` output (`iv(12B) || ciphertext_with_tag`)
/// into its IV and authenticated ciphertext slices.
pub fn split_sealed_preview_ring_blob(blob: &[u8]) -> Result<([u8; 12], &[u8]), PreviewRingError> {
    if blob.len() < ANDROID_GCM_IV_BYTES + ANDROID_GCM_TAG_BYTES
        || blob.len() > MAX_SEALED_PREVIEW_RING_BYTES
    {
        return Err(PreviewRingError::InvalidSealedBlob);
    }
    let iv: [u8; ANDROID_GCM_IV_BYTES] = blob[..ANDROID_GCM_IV_BYTES]
        .try_into()
        .map_err(|_| PreviewRingError::InvalidSealedBlob)?;
    Ok((iv, &blob[ANDROID_GCM_IV_BYTES..]))
}

/// Strictly validates a relative route reference for safe Android notification navigation.
pub fn sanitize_android_route_ref(raw: Option<&str>) -> Option<String> {
    raw.filter(|r| validate_route_ref(r).is_ok())
        .map(str::to_owned)
}

/// Formats a decrypted [`NotificationHintV1`] into plain end-user notification title and body.
pub fn format_notification_hint(hint: &NotificationHintV1) -> (String, String) {
    let title = match hint.channel_title() {
        Some(channel) if !channel.trim().is_empty() => {
            format!("{} · {}", hint.space_title(), channel)
        }
        _ => hint.space_title().to_owned(),
    };
    let sender = hint.sender_label().trim();
    let excerpt = hint.excerpt().trim();
    let body = if !sender.is_empty() && !excerpt.is_empty() {
        format!("{sender}: {excerpt}")
    } else if !excerpt.is_empty() {
        excerpt.to_owned()
    } else if !sender.is_empty() {
        match hint.kind() {
            HintKind::Mention => format!("{sender} mentioned you"),
            HintKind::InviteOrControl => format!("Invitation from {sender}"),
            HintKind::DirectMessage | HintKind::GroupMessage => {
                format!("New message from {sender}")
            }
        }
    } else {
        match hint.kind() {
            HintKind::Mention => "You were mentioned".to_owned(),
            HintKind::InviteOrControl => "New invitation".to_owned(),
            HintKind::DirectMessage | HintKind::GroupMessage => "New message".to_owned(),
        }
    };
    (title, body)
}

/// Unpacks a fixed-bucket binary push frame and decrypts an `EncryptedHint` using the
/// provided plaintext preview keyring. Always fails closed to `Tickle` on missing keys,
/// invalid frames, corrupt rings, or AEAD authentication failure.
pub fn decrypt_android_push_frame(
    frame_bytes: &[u8],
    ring_plaintext: &[u8],
) -> AndroidPushDecryptResult {
    decrypt_android_push_frame_for_account(frame_bytes, ring_plaintext, None)
}

/// Unpacks a fixed-bucket binary push frame and decrypts an `EncryptedHint`, optionally
/// enforcing an expected `account_id_hash`. Always fails closed to `Tickle`.
pub fn decrypt_android_push_frame_for_account(
    frame_bytes: &[u8],
    ring_plaintext: &[u8],
    expected_account_id_hash: Option<&[u8; 32]>,
) -> AndroidPushDecryptResult {
    let frame = match PushFrameV1::unpack(frame_bytes) {
        Ok(parsed) => parsed,
        Err(_) => {
            return AndroidPushDecryptResult::Tickle {
                pin_id_hex: String::new(),
            };
        }
    };

    match frame {
        PushFrameV1::Tickle { pin_id, .. } => AndroidPushDecryptResult::Tickle {
            pin_id_hex: hex::encode(pin_id),
        },
        PushFrameV1::EncryptedHint {
            mailbox_id,
            pin_id,
            nonce,
            ciphertext,
        } => {
            let pin_id_hex = hex::encode(pin_id);
            let Ok(ring) =
                decode_preview_ring_for_account(ring_plaintext, expected_account_id_hash)
            else {
                return AndroidPushDecryptResult::Tickle { pin_id_hex };
            };
            for entry in &ring.entries {
                if entry.mailbox_id != mailbox_id {
                    continue;
                }
                if let Ok(hint) = decrypt_stripped_notify_hint(
                    &entry.notify_aead_key,
                    &entry.envelope_aad,
                    &nonce,
                    &ciphertext,
                ) {
                    let (title, body) = format_notification_hint(&hint);
                    let route_ref = sanitize_android_route_ref(hint.route_ref());
                    return AndroidPushDecryptResult::Hint {
                        hint_id_hex: hex::encode(hint.hint_id()),
                        title,
                        body,
                        route_ref,
                        pin_id_hex,
                    };
                }
            }
            AndroidPushDecryptResult::Tickle { pin_id_hex }
        }
    }
}

/// Produces a fail-closed Tickle result for a frame when the preview ring is absent or
/// cannot be unwrapped.
pub fn tickle_fallback_for_frame(frame_bytes: &[u8]) -> AndroidPushDecryptResult {
    let pin_id_hex = PushFrameV1::unpack(frame_bytes)
        .map(|f| hex::encode(f.pin_id()))
        .unwrap_or_default();
    AndroidPushDecryptResult::Tickle { pin_id_hex }
}

/// Validates an Android package identifier for distributor selection.
pub fn validate_android_package_name(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_DISTRIBUTOR_PACKAGE_BYTES {
        return Err("invalid distributor package name".to_owned());
    }
    let mut segment_count = 0usize;
    for seg in trimmed.split('.') {
        if seg.is_empty() {
            return Err("invalid distributor package name".to_owned());
        }
        let mut chars = seg.chars();
        let Some(first) = chars.next() else {
            return Err("invalid distributor package name".to_owned());
        };
        if !first.is_ascii_alphabetic() && first != '_' {
            return Err("invalid distributor package name".to_owned());
        }
        if !chars.all(|c| c.is_ascii_alphanumeric() || c == '_') {
            return Err("invalid distributor package name".to_owned());
        }
        segment_count = segment_count.saturating_add(1);
    }
    if segment_count < 2 {
        return Err("distributor package name must contain at least two segments".to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Validates and normalizes an optional uncompressed P-256 application server public key
/// (provided as 130-char hex or base64url) into the 87-char unpadded base64url form expected
/// by the Android push connector.
pub fn normalize_vapid_public_key_for_unifiedpush(
    raw: Option<&str>,
) -> Result<Option<String>, String> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let decoded = if trimmed.len() == P256_UNCOMPRESSED_KEY_BYTES * 2
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        hex::decode(trimmed).map_err(|_| "invalid application server public key hex".to_owned())?
    } else {
        let stripped = trimmed.trim_end_matches('=');
        URL_SAFE_NO_PAD
            .decode(stripped)
            .map_err(|_| "invalid application server public key encoding".to_owned())?
    };
    if decoded.len() != P256_UNCOMPRESSED_KEY_BYTES || decoded.first().copied() != Some(0x04) {
        return Err("application server public key must be a 65-byte uncompressed key".to_owned());
    }
    Ok(Some(URL_SAFE_NO_PAD.encode(&decoded)))
}

/// Atomically writes a Keystore-sealed preview keyring blob to `<dir>/push_preview_ring_v1.bin`
/// with strict `0o600` file permissions on Unix platforms.
pub fn write_sealed_preview_ring_file(
    dir: &Path,
    sealed_bytes: &[u8],
) -> Result<PathBuf, PreviewRingError> {
    let _ = split_sealed_preview_ring_blob(sealed_bytes)?;
    fs::create_dir_all(dir).map_err(|e| PreviewRingError::Io(format!("create ring dir: {e}")))?;

    let mut suffix_bytes = [0u8; 8];
    getrandom::fill(&mut suffix_bytes)
        .map_err(|e| PreviewRingError::Io(format!("random temp suffix: {e}")))?;
    let staging_path = dir.join(format!(
        ".{PUSH_PREVIEW_RING_FILENAME}.tmp.{}",
        hex::encode(suffix_bytes)
    ));
    let target_path = dir.join(PUSH_PREVIEW_RING_FILENAME);

    let mut open_opts = OpenOptions::new();
    open_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        open_opts.mode(0o600);
    }

    let mut file = open_opts
        .open(&staging_path)
        .map_err(|e| PreviewRingError::Io(format!("create staging file: {e}")))?;

    let write_res = (|| -> Result<(), PreviewRingError> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .map_err(|e| PreviewRingError::Io(format!("chmod staging file: {e}")))?;
        }
        file.write_all(sealed_bytes)
            .map_err(|e| PreviewRingError::Io(format!("write staging file: {e}")))?;
        file.sync_all()
            .map_err(|e| PreviewRingError::Io(format!("fsync staging file: {e}")))?;
        Ok(())
    })();

    drop(file);
    if let Err(err) = write_res {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of staging file after write failure"
        )]
        let _ = fs::remove_file(&staging_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&staging_path, &target_path) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort cleanup of staging file after rename failure"
        )]
        let _ = fs::remove_file(&staging_path);
        return Err(PreviewRingError::Io(format!("atomic rename ring: {err}")));
    }

    #[cfg(unix)]
    if let Ok(parent_dir) = File::open(dir) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort directory fsync after atomic rename"
        )]
        let _ = parent_dir.sync_all();
    }

    Ok(target_path)
}

/// Reads `<dir>/push_preview_ring_v1.bin` safely, verifying file type, bounded size,
/// and strict `0o600` owner-only permissions on Unix platforms.
pub fn read_sealed_preview_ring_file(dir: &Path) -> Result<Option<Vec<u8>>, PreviewRingError> {
    let path = dir.join(PUSH_PREVIEW_RING_FILENAME);
    let sym_meta = match fs::symlink_metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(PreviewRingError::Io(format!("stat ring file: {err}"))),
    };
    if !sym_meta.file_type().is_file() {
        return Err(PreviewRingError::UnsafeFilePermissions);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if sym_meta.mode() & 0o077 != 0 {
            return Err(PreviewRingError::UnsafeFilePermissions);
        }
    }
    if sym_meta.len() > u64::try_from(MAX_SEALED_PREVIEW_RING_BYTES).unwrap_or(u64::MAX) {
        return Err(PreviewRingError::InvalidSealedBlob);
    }

    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags, open};
        match open(
            &path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK,
            Mode::empty(),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(rustix::io::Errno::LOOP) => return Err(PreviewRingError::UnsafeFilePermissions),
            Err(e) => return Err(PreviewRingError::Io(format!("open ring: {e}"))),
        }
    };
    #[cfg(not(unix))]
    let file = File::open(&path).map_err(|e| PreviewRingError::Io(format!("open ring: {e}")))?;
    let meta = file
        .metadata()
        .map_err(|e| PreviewRingError::Io(format!("fstat ring: {e}")))?;
    if !meta.is_file() {
        return Err(PreviewRingError::UnsafeFilePermissions);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.mode() & 0o077 != 0 || meta.dev() != sym_meta.dev() || meta.ino() != sym_meta.ino()
        {
            return Err(PreviewRingError::UnsafeFilePermissions);
        }
    }

    let cap = u64::try_from(MAX_SEALED_PREVIEW_RING_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut bytes = Vec::new();
    file.take(cap)
        .read_to_end(&mut bytes)
        .map_err(|e| PreviewRingError::Io(format!("read ring: {e}")))?;
    if bytes.len() > MAX_SEALED_PREVIEW_RING_BYTES {
        return Err(PreviewRingError::InvalidSealedBlob);
    }
    Ok(Some(bytes))
}

/// Removes `<dir>/push_preview_ring_v1.bin` if present.
pub fn remove_sealed_preview_ring_file(dir: &Path) -> Result<(), PreviewRingError> {
    let path = dir.join(PUSH_PREVIEW_RING_FILENAME);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(PreviewRingError::Io(format!("remove ring: {err}"))),
    }
}

/// Classifies the Android push side effect to perform after a dispatched host command succeeds.
pub fn classify_android_push_command(
    command: &str,
    target_node_id: Option<u64>,
    result: &Value,
) -> AndroidPushCommandEffect {
    match command {
        "close_node" | "close_accounts_workspace" | "set_active_account" | "reopen_account" => {
            AndroidPushCommandEffect::WipeRing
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
        | "remove_space"
        | "claim_invitation" => match target_node_id {
            Some(node_id) => AndroidPushCommandEffect::SyncNode(node_id),
            None => AndroidPushCommandEffect::None,
        },
        "open_node" => match result.as_u64().or(target_node_id) {
            Some(node_id) => AndroidPushCommandEffect::SyncNode(node_id),
            None => AndroidPushCommandEffect::None,
        },
        "update_client_preferences" => match extract_foreground_sync_toggle(result) {
            Some(enabled) => AndroidPushCommandEffect::SyncForegroundService(enabled),
            None => AndroidPushCommandEffect::None,
        },
        "open_accounts_workspace" => AndroidPushCommandEffect::SyncWorkspace {
            wipe_first: false,
            active_node_id: extract_active_open_node_id(result),
            foreground_sync_enabled: result
                .get("preferences")
                .and_then(extract_foreground_sync_toggle),
        },
        "remove_account" => AndroidPushCommandEffect::SyncWorkspace {
            wipe_first: true,
            active_node_id: extract_active_open_node_id(result),
            foreground_sync_enabled: result
                .get("preferences")
                .and_then(extract_foreground_sync_toggle),
        },
        _ => AndroidPushCommandEffect::None,
    }
}

/// Extracts the active account's open `nodeId` from an `AccountsWorkspace` JSON value.
pub fn extract_active_open_node_id(workspace: &Value) -> Option<u64> {
    let active_id = workspace.get("activeAccountId").and_then(Value::as_str)?;
    let accounts = workspace.get("accounts").and_then(Value::as_array)?;
    for account in accounts {
        if account.get("accountId").and_then(Value::as_str) != Some(active_id) {
            continue;
        }
        let state = account.get("nodeState")?;
        if state.get("kind").and_then(Value::as_str) == Some("open") {
            return state.get("nodeId").and_then(Value::as_u64);
        }
        return None;
    }
    None
}

/// Extracts `network.androidForegroundSyncEnabled` from a `ClientPreferences` JSON value.
pub fn extract_foreground_sync_toggle(prefs: &Value) -> Option<bool> {
    prefs
        .get("network")
        .and_then(|net| net.get("androidForegroundSyncEnabled"))
        .and_then(Value::as_bool)
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum PendingSubscriptionAction {
    Update(PushDeviceTargetInput),
    Clear,
}

#[derive(Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
enum KotlinSubscriptionStateJson {
    Unregistered {
        generation: i64,
    },
    Endpoint {
        generation: i64,
        endpoint: String,
        p256dh: String,
        auth: String,
        #[serde(rename = "useVapid", default)]
        use_vapid: bool,
    },
    None {
        #[allow(
            dead_code,
            reason = "required field ensures malformed JSON without generation fails closed"
        )]
        generation: i64,
    },
}

#[cfg_attr(
    not(target_os = "android"),
    allow(
        dead_code,
        reason = "invoked when rehydrating atomic Kotlin subscription state on Android and in unit tests"
    )
)]
fn parse_kotlin_subscription_state_json(raw: &str) -> Option<(PendingSubscriptionAction, i64)> {
    let parsed = serde_json::from_str::<KotlinSubscriptionStateJson>(raw).ok()?;
    match parsed {
        KotlinSubscriptionStateJson::Unregistered { generation } => {
            Some((PendingSubscriptionAction::Clear, generation))
        }
        KotlinSubscriptionStateJson::Endpoint {
            generation,
            endpoint,
            p256dh,
            auth,
            use_vapid,
        } => {
            if endpoint.trim().is_empty() || p256dh.trim().is_empty() || auth.trim().is_empty() {
                return None;
            }
            Some((
                PendingSubscriptionAction::Update(PushDeviceTargetInput {
                    endpoint,
                    p256dh,
                    auth,
                    use_vapid,
                }),
                generation,
            ))
        }
        KotlinSubscriptionStateJson::None { .. } => None,
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct SequencedSubscriptionAction {
    generation: u64,
    kotlin_gen: Option<i64>,
    action: PendingSubscriptionAction,
}

#[derive(Default)]
struct AndroidPushHostBridgeState {
    app_handle: Option<AppHandle>,
    next_subscription_gen: u64,
    max_seen_kotlin_gen: Option<i64>,
    pending_subscription: Option<SequencedSubscriptionAction>,
    last_synced_node_kotlin_gen: Option<(u64, i64)>,
    pending_route: Option<String>,
}

impl AndroidPushHostBridgeState {
    fn enqueue_subscription(
        &mut self,
        action: PendingSubscriptionAction,
        kotlin_gen: Option<i64>,
    ) -> Option<u64> {
        if let Some(kg) = kotlin_gen {
            if self.max_seen_kotlin_gen.is_some_and(|max| kg < max) {
                return None;
            }
            self.max_seen_kotlin_gen = Some(kg);
        }
        self.next_subscription_gen = self.next_subscription_gen.saturating_add(1);
        let generation = self.next_subscription_gen;
        self.pending_subscription = Some(SequencedSubscriptionAction {
            generation,
            kotlin_gen,
            action,
        });
        Some(generation)
    }

    #[cfg_attr(
        not(target_os = "android"),
        allow(
            dead_code,
            reason = "invoked when rehydrating Kotlin subscription state on Android and in unit tests"
        )
    )]
    fn enqueue_rehydrated_kotlin_subscription(
        &mut self,
        node_id: u64,
        action: PendingSubscriptionAction,
        kotlin_gen: i64,
    ) -> Option<u64> {
        if self.max_seen_kotlin_gen.is_some_and(|max| kotlin_gen < max) {
            return None;
        }
        if let Some(ref cur) = self.pending_subscription
            && cur
                .kotlin_gen
                .is_some_and(|existing| existing >= kotlin_gen)
        {
            return None;
        }
        if self.pending_subscription.is_none()
            && self.last_synced_node_kotlin_gen == Some((node_id, kotlin_gen))
        {
            return None;
        }
        self.enqueue_subscription(action, Some(kotlin_gen))
    }

    fn mark_subscription_synced(
        &mut self,
        node_id: u64,
        expected_gen: u64,
        kotlin_gen: Option<i64>,
    ) -> bool {
        if self
            .pending_subscription
            .as_ref()
            .is_some_and(|cur| cur.generation == expected_gen)
        {
            self.pending_subscription = None;
            if let Some(kgen) = kotlin_gen {
                self.last_synced_node_kotlin_gen = Some((node_id, kgen));
            }
            true
        } else {
            false
        }
    }

    fn clear_synced_node(&mut self) {
        self.last_synced_node_kotlin_gen = None;
    }
}

#[derive(Default)]
struct PreviewRingFenceState {
    active_node_id: u64,
    epoch: u64,
}

impl PreviewRingFenceState {
    fn set_active_node(&mut self, next: u64) -> bool {
        let prev = self.active_node_id;
        self.active_node_id = next;
        let changed = next == 0 || prev != next;
        if changed {
            self.epoch = self.epoch.saturating_add(1);
        }
        changed
    }

    #[cfg_attr(
        not(target_os = "android"),
        allow(
            dead_code,
            reason = "fences preview ring writes on Android and in desktop unit tests"
        )
    )]
    fn begin_sync(&mut self, node_id: u64) -> Option<u64> {
        if node_id == 0 || self.active_node_id != node_id {
            return None;
        }
        self.epoch = self.epoch.saturating_add(1);
        Some(self.epoch)
    }

    #[cfg_attr(
        not(target_os = "android"),
        allow(
            dead_code,
            reason = "fences preview ring writes on Android and in desktop unit tests"
        )
    )]
    fn is_current(&self, node_id: u64, expected_epoch: u64) -> bool {
        node_id != 0 && self.active_node_id == node_id && self.epoch == expected_epoch
    }

    fn invalidate(&mut self) {
        self.epoch = self.epoch.saturating_add(1);
    }
}

static HOST_BRIDGE_STATE: OnceLock<Mutex<AndroidPushHostBridgeState>> = OnceLock::new();
static ACTIVE_PUSH_NODE_ID: AtomicU64 = AtomicU64::new(0);
static SUBSCRIPTION_DRAIN_LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
static PREVIEW_RING_FENCE: OnceLock<Mutex<PreviewRingFenceState>> = OnceLock::new();
#[cfg(target_os = "android")]
static PREVIEW_RING_IO_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

fn bridge_state() -> &'static Mutex<AndroidPushHostBridgeState> {
    HOST_BRIDGE_STATE.get_or_init(|| Mutex::new(AndroidPushHostBridgeState::default()))
}

fn subscription_drain_lock() -> &'static tokio::sync::Mutex<()> {
    SUBSCRIPTION_DRAIN_LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn preview_ring_fence() -> &'static Mutex<PreviewRingFenceState> {
    PREVIEW_RING_FENCE.get_or_init(|| Mutex::new(PreviewRingFenceState::default()))
}

#[cfg(target_os = "android")]
fn preview_ring_io_lock() -> &'static Mutex<()> {
    PREVIEW_RING_IO_LOCK.get_or_init(|| Mutex::new(()))
}

#[cfg(target_os = "android")]
fn begin_preview_ring_sync(node_id: u64) -> Option<u64> {
    let mut fence = preview_ring_fence()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    fence.begin_sync(node_id)
}

#[cfg(target_os = "android")]
fn is_preview_ring_sync_current(node_id: u64, expected_epoch: u64) -> bool {
    let fence = preview_ring_fence()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    fence.is_current(node_id, expected_epoch)
}

fn invalidate_preview_ring_fence() {
    let mut fence = preview_ring_fence()
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    fence.invalidate();
}

/// Registers the running Tauri [`AppHandle`] so Android push callbacks can emit
/// non-secret status and notification-route events to the live host window.
pub fn register_tauri_app_handle(app: AppHandle) {
    let mut guard = bridge_state().lock().unwrap_or_else(|e| e.into_inner());
    guard.app_handle = Some(app);
}

/// Records the active node ID for Android push subscription updates and clears it on teardown.
pub fn set_active_push_node(node_id: Option<u64>) {
    let next = node_id.unwrap_or(0);
    let changed = {
        let mut fence = preview_ring_fence()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let changed = fence.set_active_node(next);
        ACTIVE_PUSH_NODE_ID.store(next, Ordering::Release);
        changed
    };
    if changed {
        let mut guard = bridge_state().lock().unwrap_or_else(|e| e.into_inner());
        guard.clear_synced_node();
    }
}

/// Consumes any validated notification `routeRef` captured from an Android notification tap.
pub fn take_pending_notification_route() -> Option<String> {
    let mut guard = bridge_state().lock().unwrap_or_else(|e| e.into_inner());
    guard.pending_route.take()
}

#[cfg_attr(
    not(target_os = "android"),
    allow(
        dead_code,
        reason = "invoked from Android JNI callbacks and unit tests on desktop"
    )
)]
pub(crate) fn record_notification_route(raw_route: &str) -> bool {
    let Some(validated) = sanitize_android_route_ref(Some(raw_route)) else {
        return false;
    };
    let app = {
        let mut guard = bridge_state().lock().unwrap_or_else(|e| e.into_inner());
        guard.pending_route = Some(validated.clone());
        guard.app_handle.clone()
    };
    if let Some(app_handle) = app {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort UI notification of route tap; route remains cached for pull"
        )]
        let _ = app_handle.emit(
            "host://notification-route",
            json!({ "routeRef": validated }),
        );
    }
    true
}

#[cfg_attr(
    not(target_os = "android"),
    allow(
        dead_code,
        reason = "invoked from Android JNI callbacks and unit tests on desktop"
    )
)]
pub(crate) fn handle_native_endpoint_update(
    endpoint: String,
    p256dh: String,
    auth: String,
    use_vapid: bool,
    kotlin_gen: i64,
) -> bool {
    if endpoint.trim().is_empty() || p256dh.trim().is_empty() || auth.trim().is_empty() {
        return false;
    }
    let input = PushDeviceTargetInput {
        endpoint,
        p256dh,
        auth,
        use_vapid,
    };
    let active_node = ACTIVE_PUSH_NODE_ID.load(Ordering::Acquire);
    let (enqueued, app) = {
        let mut guard = bridge_state().lock().unwrap_or_else(|e| e.into_inner());
        let seq =
            guard.enqueue_subscription(PendingSubscriptionAction::Update(input), Some(kotlin_gen));
        (seq.is_some(), guard.app_handle.clone())
    };
    if !enqueued {
        return false;
    }
    if active_node != 0 {
        tauri::async_runtime::spawn(async move {
            drain_pending_subscription_for_node(active_node).await;
            sync_preview_ring_for_node(active_node).await;
        });
    }
    if let Some(app_handle) = app {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort non-secret push registration status event"
        )]
        let _ = app_handle.emit(
            "host://android-push-state",
            json!({ "state": "registered", "hasEndpoint": true }),
        );
    }
    active_node != 0
}

#[cfg_attr(
    not(target_os = "android"),
    allow(
        dead_code,
        reason = "invoked from Android JNI callbacks and unit tests on desktop"
    )
)]
pub(crate) fn handle_native_unregistered(reason: String, kotlin_gen: i64) -> bool {
    let active_node = ACTIVE_PUSH_NODE_ID.load(Ordering::Acquire);
    let (enqueued, app) = {
        let mut guard = bridge_state().lock().unwrap_or_else(|e| e.into_inner());
        let seq = guard.enqueue_subscription(PendingSubscriptionAction::Clear, Some(kotlin_gen));
        (seq.is_some(), guard.app_handle.clone())
    };
    if !enqueued {
        return false;
    }
    if active_node != 0 {
        tauri::async_runtime::spawn(async move {
            drain_pending_subscription_for_node(active_node).await;
            sync_preview_ring_for_node(active_node).await;
        });
    }
    if let Some(app_handle) = app {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort non-secret push unregistration status event"
        )]
        let _ = app_handle.emit(
            "host://android-push-state",
            json!({ "state": "unregistered", "hasEndpoint": false, "reason": reason }),
        );
    }
    active_node != 0
}

async fn ack_kotlin_subscription_synced(kotlin_gen: i64) {
    #[cfg(not(target_os = "android"))]
    {
        let _ = kotlin_gen;
    }
    #[cfg(target_os = "android")]
    {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort generation-fenced ack of persisted Kotlin push state"
        )]
        let _ = tokio::task::spawn_blocking(move || {
            android_jni::jni_ack_subscription_synced(kotlin_gen)
        })
        .await;
    }
}

/// Applies any queued Android push endpoint/unregistration update and reconciles the
/// independent Android preview keyring for `node_id`.
pub async fn handle_host_command_effect(
    command: &str,
    target_node_id: Option<u64>,
    result: &Value,
) {
    match classify_android_push_command(command, target_node_id, result) {
        AndroidPushCommandEffect::None => {}
        AndroidPushCommandEffect::WipeRing => {
            set_active_push_node(None);
            wipe_preview_ring().await;
        }
        AndroidPushCommandEffect::SyncNode(node_id) => {
            set_active_push_node(Some(node_id));
            flush_pending_subscription_for_node(node_id).await;
            sync_preview_ring_for_node(node_id).await;
        }
        AndroidPushCommandEffect::SyncForegroundService(enabled) => {
            set_foreground_sync_enabled(enabled).await;
        }
        AndroidPushCommandEffect::SyncWorkspace {
            wipe_first,
            active_node_id,
            foreground_sync_enabled,
        } => {
            if wipe_first {
                set_active_push_node(None);
                wipe_preview_ring().await;
            }
            if let Some(enabled) = foreground_sync_enabled {
                set_foreground_sync_enabled(enabled).await;
            }
            match active_node_id {
                Some(node_id) => {
                    set_active_push_node(Some(node_id));
                    flush_pending_subscription_for_node(node_id).await;
                    sync_preview_ring_for_node(node_id).await;
                }
                None => {
                    set_active_push_node(None);
                    wipe_preview_ring().await;
                }
            }
        }
    }
}

/// Synchronously wipes the Android preview keyring file and Keystore alias on Android.
pub fn wipe_preview_ring_sync_now() {
    set_active_push_node(None);
    invalidate_preview_ring_fence();
    #[cfg(target_os = "android")]
    {
        let _io_guard = preview_ring_io_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        android_jni::wipe_preview_ring_sync();
    }
}

/// Clears the active node tracking and wipes the Android preview keyring + Keystore key.
pub async fn wipe_preview_ring() {
    invalidate_preview_ring_fence();
    #[cfg(target_os = "android")]
    {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort blocking cleanup of preview ring file and keystore alias"
        )]
        let _ = tokio::task::spawn_blocking(|| {
            let _io_guard = preview_ring_io_lock()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            android_jni::wipe_preview_ring_sync();
        })
        .await;
    }
}

#[cfg(target_os = "android")]
async fn wipe_preview_ring_if_current(node_id: u64, sync_epoch: u64) {
    if !is_preview_ring_sync_current(node_id, sync_epoch) {
        return;
    }
    #[expect(
        clippy::let_underscore_must_use,
        reason = "best-effort epoch-fenced preview ring cleanup"
    )]
    let _ = tokio::task::spawn_blocking(move || {
        let _io_guard = preview_ring_io_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !is_preview_ring_sync_current(node_id, sync_epoch) {
            return;
        }
        android_jni::wipe_preview_ring_sync();
    })
    .await;
}

/// Syncs `space_os::runtime_services::host::collect_push_preview_ring_entries(node_id)` into
/// the Android Keystore-wrapped `push_preview_ring_v1.bin` file, or wipes it immediately when
/// preview is disabled or the node is not unlocked.
pub async fn sync_preview_ring_for_node(node_id: u64) {
    #[cfg(not(target_os = "android"))]
    {
        let _ = node_id;
    }
    #[cfg(target_os = "android")]
    {
        let Some(sync_epoch) = begin_preview_ring_sync(node_id) else {
            return;
        };
        let Ok(status) = host::node_status(node_id).await else {
            wipe_preview_ring_if_current(node_id, sync_epoch).await;
            return;
        };
        let NodeIdentityState::Unlocked { user_hex, .. } = status.identity else {
            wipe_preview_ring_if_current(node_id, sync_epoch).await;
            return;
        };
        let Ok(entries) = host::collect_push_preview_ring_entries(node_id).await else {
            wipe_preview_ring_if_current(node_id, sync_epoch).await;
            return;
        };
        if entries.is_empty() {
            wipe_preview_ring_if_current(node_id, sync_epoch).await;
            return;
        }
        let account_hash = compute_account_id_hash(&user_hex);
        let ring_entries: Vec<PreviewRingEntry> = entries
            .iter()
            .map(PreviewRingEntry::from_host_entry)
            .collect();
        let Ok(encoded) = encode_preview_ring(account_hash, &ring_entries) else {
            wipe_preview_ring_if_current(node_id, sync_epoch).await;
            return;
        };
        if !is_preview_ring_sync_current(node_id, sync_epoch) {
            return;
        }
        let write_outcome = tokio::task::spawn_blocking(move || {
            let _io_guard = preview_ring_io_lock()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if !is_preview_ring_sync_current(node_id, sync_epoch) {
                return Ok(false);
            }
            android_jni::write_encrypted_preview_ring_sync(&encoded).map(|()| true)
        })
        .await;
        let write_failed = match write_outcome {
            Ok(Ok(_written_or_skipped)) => false,
            Ok(Err(_)) | Err(_) => true,
        };
        if write_failed {
            wipe_preview_ring_if_current(node_id, sync_epoch).await;
        }
    }
}

async fn drain_pending_subscription_for_node(node_id: u64) {
    let _drain_guard = subscription_drain_lock().lock().await;
    loop {
        if ACTIVE_PUSH_NODE_ID.load(Ordering::Acquire) != node_id {
            break;
        }
        let pending = {
            let guard = bridge_state().lock().unwrap_or_else(|e| e.into_inner());
            guard.pending_subscription.clone()
        };
        let Some(sequenced) = pending else {
            break;
        };
        let res = match sequenced.action {
            PendingSubscriptionAction::Update(target) => {
                host::push_update_device_subscription(node_id, Some(target)).await
            }
            PendingSubscriptionAction::Clear => {
                host::push_update_device_subscription(node_id, None).await
            }
        };
        if res.is_ok() {
            if ACTIVE_PUSH_NODE_ID.load(Ordering::Acquire) != node_id {
                break;
            }
            let synced_latest = {
                let mut guard = bridge_state().lock().unwrap_or_else(|e| e.into_inner());
                guard.mark_subscription_synced(node_id, sequenced.generation, sequenced.kotlin_gen)
            };
            if synced_latest && let Some(kotlin_gen) = sequenced.kotlin_gen {
                ack_kotlin_subscription_synced(kotlin_gen).await;
            }
        } else {
            // Stop retrying the same failed generation immediately; only loop if a newer
            // generation arrived while this RPC was in flight.
            let same_generation_still_pending = {
                let guard = bridge_state().lock().unwrap_or_else(|e| e.into_inner());
                guard
                    .pending_subscription
                    .as_ref()
                    .is_none_or(|cur| cur.generation == sequenced.generation)
            };
            if same_generation_still_pending {
                break;
            }
        }
    }
}

async fn flush_pending_subscription_for_node(node_id: u64) {
    #[cfg(target_os = "android")]
    {
        // Atomically read Kotlin's persisted endpoint or pending unregistration state so
        // cold app restarts always rehydrate in-memory `delivery_target` into PushClientComponent.
        let polled = tokio::task::spawn_blocking(android_jni::read_kotlin_subscription_state)
            .await
            .ok()
            .flatten();
        if let Some((action, kotlin_gen)) = polled {
            let mut guard = bridge_state().lock().unwrap_or_else(|e| e.into_inner());
            let _ = guard.enqueue_rehydrated_kotlin_subscription(node_id, action, kotlin_gen);
        }
    }

    drain_pending_subscription_for_node(node_id).await;
}

/// Synchronizes the opt-in Android foreground sync service state.
pub async fn set_foreground_sync_enabled(enabled: bool) {
    #[cfg(not(target_os = "android"))]
    {
        let _ = enabled;
    }
    #[cfg(target_os = "android")]
    {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort foreground service toggle via Android JNI"
        )]
        let _ = tokio::task::spawn_blocking(move || {
            android_jni::jni_set_foreground_sync_enabled(enabled)
        })
        .await;
    }
}

/// Lists installed Android push distributors and non-secret notification/battery status.
pub async fn list_distributors() -> Result<AndroidPushDistributorsStatus, String> {
    #[cfg(not(target_os = "android"))]
    {
        Ok(AndroidPushDistributorsStatus::default())
    }
    #[cfg(target_os = "android")]
    {
        tokio::task::spawn_blocking(android_jni::jni_list_distributors)
            .await
            .map_err(|e| format!("android distributor query task failed: {e}"))?
    }
}

/// Selects an installed Android push distributor and initiates registration.
pub async fn select_distributor(
    distributor_package: String,
    vapid_public_key: Option<String>,
) -> Result<AndroidPushActionResult, String> {
    let package_name = validate_android_package_name(&distributor_package)?;
    let normalized_vapid = normalize_vapid_public_key_for_unifiedpush(vapid_public_key.as_deref())?;
    #[cfg(not(target_os = "android"))]
    {
        let _ = (package_name, normalized_vapid);
        Ok(AndroidPushActionResult {
            supported: false,
            ok: false,
            status: "unsupported",
            message: Some(
                "Android push distributor selection is unavailable on this platform".to_owned(),
            ),
        })
    }
    #[cfg(target_os = "android")]
    {
        let ok = tokio::task::spawn_blocking(move || {
            android_jni::jni_select_distributor(&package_name, normalized_vapid.as_deref())
        })
        .await
        .map_err(|e| format!("android distributor selection task failed: {e}"))??;
        Ok(AndroidPushActionResult {
            supported: true,
            ok,
            status: if ok { "registered" } else { "rejected" },
            message: (!ok).then(|| "Selected distributor is unavailable".to_owned()),
        })
    }
}

/// Unregisters the active Android push distributor and clears the active node's device subscription.
pub async fn unregister_distributor() -> Result<AndroidPushActionResult, String> {
    #[cfg(not(target_os = "android"))]
    {
        Ok(AndroidPushActionResult {
            supported: false,
            ok: false,
            status: "unsupported",
            message: Some("Android push unregistration is unavailable on this platform".to_owned()),
        })
    }
    #[cfg(target_os = "android")]
    {
        let ok = tokio::task::spawn_blocking(android_jni::jni_unregister_distributor)
            .await
            .map_err(|e| format!("android unregister task failed: {e}"))??;
        let active_node = ACTIVE_PUSH_NODE_ID.load(Ordering::Acquire);
        if active_node != 0 {
            flush_pending_subscription_for_node(active_node).await;
            sync_preview_ring_for_node(active_node).await;
        }
        Ok(AndroidPushActionResult {
            supported: true,
            ok,
            status: if ok { "unregistered" } else { "failed" },
            message: None,
        })
    }
}

/// Requests runtime `POST_NOTIFICATIONS` permission on Android 13+ or reports current state.
pub async fn request_notification_permission() -> Result<AndroidPushPermissionResult, String> {
    #[cfg(not(target_os = "android"))]
    {
        Ok(AndroidPushPermissionResult {
            supported: false,
            granted: false,
            status: "unsupported".to_owned(),
        })
    }
    #[cfg(target_os = "android")]
    {
        let status = tokio::task::spawn_blocking(android_jni::jni_request_notification_permission)
            .await
            .map_err(|e| format!("android notification permission task failed: {e}"))??;
        let granted = status == "granted";
        Ok(AndroidPushPermissionResult {
            supported: true,
            granted,
            status,
        })
    }
}

/// Opens Android battery optimization settings so background push delivery stays reliable.
pub async fn open_battery_settings() -> Result<AndroidPushActionResult, String> {
    #[cfg(not(target_os = "android"))]
    {
        Ok(AndroidPushActionResult {
            supported: false,
            ok: false,
            status: "unsupported",
            message: Some("Android battery settings are unavailable on this platform".to_owned()),
        })
    }
    #[cfg(target_os = "android")]
    {
        let ok = tokio::task::spawn_blocking(android_jni::jni_open_battery_settings)
            .await
            .map_err(|e| format!("android battery settings task failed: {e}"))??;
        Ok(AndroidPushActionResult {
            supported: true,
            ok,
            status: if ok { "opened" } else { "unavailable" },
            message: (!ok).then(|| "Unable to open battery settings".to_owned()),
        })
    }
}

#[cfg(target_os = "android")]
pub(crate) mod android_jni {
    use std::path::PathBuf;
    use std::sync::OnceLock;

    use blind_push::PUSH_BUCKET_HINT_LARGE_BYTES;
    use jni::errors::Error as JniError;
    use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
    use jni::sys::{JNI_FALSE, JNI_TRUE, jboolean, jlong, jstring};
    use jni::{JNIEnv, JavaVM};
    use zeroize::Zeroizing;

    use super::{
        AndroidPushDecryptResult, AndroidPushDistributorsStatus, PUSH_PREVIEW_KEYSTORE_ALIAS,
        PUSH_PREVIEW_RING_AAD, PendingSubscriptionAction, PreviewRingError,
        decrypt_android_push_frame, handle_native_endpoint_update, handle_native_unregistered,
        parse_kotlin_subscription_state_json, read_sealed_preview_ring_file,
        record_notification_route, remove_sealed_preview_ring_file, split_sealed_preview_ring_blob,
        tickle_fallback_for_frame, write_sealed_preview_ring_file,
    };

    const JNI_LOCAL_FRAME_CAPACITY: i32 = 24;

    struct AndroidPushJniRuntime {
        jvm: JavaVM,
        app_context: GlobalRef,
        files_dir: PathBuf,
        keystore_class: GlobalRef,
        unified_push_class: Option<GlobalRef>,
        background_sync_class: Option<GlobalRef>,
    }

    static ANDROID_PUSH_RT: OnceLock<AndroidPushJniRuntime> = OnceLock::new();

    struct LocalJniErr(String);

    impl From<JniError> for LocalJniErr {
        fn from(_: JniError) -> Self {
            Self("android jni operation failed".to_owned())
        }
    }

    impl From<String> for LocalJniErr {
        fn from(msg: String) -> Self {
            Self(msg)
        }
    }

    fn clear_exc(env: &mut JNIEnv<'_>, msg: &str) -> String {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "clear pending JVM exception before returning Rust error"
        )]
        let _ = env.exception_clear();
        msg.to_owned()
    }

    fn resolve_files_dir_from_context(
        env: &mut JNIEnv<'_>,
        app_context: &JObject<'_>,
    ) -> Result<PathBuf, String> {
        let dir_obj = env
            .call_method(app_context, "getFilesDir", "()Ljava/io/File;", &[])
            .map_err(|_| clear_exc(env, "Context.getFilesDir failed"))?
            .l()
            .map_err(|_| clear_exc(env, "Context.getFilesDir returned non-object"))?;
        if dir_obj.is_null() {
            return Err("Context.getFilesDir returned null".to_owned());
        }
        let path_obj = env
            .call_method(&dir_obj, "getAbsolutePath", "()Ljava/lang/String;", &[])
            .map_err(|_| clear_exc(env, "File.getAbsolutePath failed"))?
            .l()
            .map_err(|_| clear_exc(env, "File.getAbsolutePath returned non-string"))?;
        if path_obj.is_null() {
            return Err("File.getAbsolutePath returned null".to_owned());
        }
        let jstr = JString::from(path_obj);
        let path: String = env
            .get_string(&jstr)
            .map_err(|_| clear_exc(env, "read filesDir string failed"))?
            .into();
        if path.trim().is_empty() {
            return Err("filesDir path is empty".to_owned());
        }
        Ok(PathBuf::from(path))
    }

    fn find_optional_global_class(env: &mut JNIEnv<'_>, internal_name: &str) -> Option<GlobalRef> {
        match env.find_class(internal_name) {
            Ok(cls) => match env.new_global_ref(cls) {
                Ok(gref) if !gref.as_obj().is_null() => Some(gref),
                _ => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "clear optional class lookup exception"
                    )]
                    let _ = env.exception_clear();
                    None
                }
            },
            Err(_) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "clear optional class lookup exception"
                )]
                let _ = env.exception_clear();
                None
            }
        }
    }

    /// Caches the Android JVM, application context, `filesDir`, and helper class references
    /// from the Java classloader without touching SQLite or any node runtime.
    pub fn init_android_push_runtime(
        env: &mut JNIEnv<'_>,
        keystore_class: &JClass<'_>,
        app_context: &JObject<'_>,
    ) -> Result<(), String> {
        if ANDROID_PUSH_RT.get().is_some() {
            return Ok(());
        }
        if keystore_class.is_null() || app_context.is_null() {
            return Err("null keystore class or app context".to_owned());
        }
        let jvm = env
            .get_java_vm()
            .map_err(|_| clear_exc(env, "android jvm unavailable"))?;
        let ctx_ref = env
            .new_global_ref(app_context)
            .map_err(|_| clear_exc(env, "app context global ref failed"))?;
        let ks_ref = env
            .new_global_ref(keystore_class)
            .map_err(|_| clear_exc(env, "keystore class global ref failed"))?;
        let files_dir = resolve_files_dir_from_context(env, app_context)?;
        let unified_push_class =
            find_optional_global_class(env, "spacekernel/host/UnifiedPushHelper");
        let background_sync_class =
            find_optional_global_class(env, "spacekernel/host/BackgroundSyncService");
        #[expect(
            clippy::let_underscore_must_use,
            reason = "OnceLock::set returns Err only if another thread already initialized it"
        )]
        let _ = ANDROID_PUSH_RT.set(AndroidPushJniRuntime {
            jvm,
            app_context: ctx_ref,
            files_dir,
            keystore_class: ks_ref,
            unified_push_class,
            background_sync_class,
        });
        Ok(())
    }

    pub fn write_encrypted_preview_ring_sync(plaintext: &[u8]) -> Result<(), PreviewRingError> {
        let rt = ANDROID_PUSH_RT.get().ok_or_else(|| {
            PreviewRingError::Keystore("android push runtime uninitialized".into())
        })?;
        let mut env = rt
            .jvm
            .attach_current_thread()
            .map_err(|_| PreviewRingError::Keystore("attach jvm thread failed".into()))?;
        let sealed = env
            .with_local_frame(
                JNI_LOCAL_FRAME_CAPACITY,
                |env| -> Result<Vec<u8>, LocalJniErr> {
                    let j_alias = env
                        .new_string(PUSH_PREVIEW_KEYSTORE_ALIAS)
                        .map_err(|_| clear_exc(env, "jni alias string failed"))?;
                    let j_aad = env
                        .byte_array_from_slice(PUSH_PREVIEW_RING_AAD)
                        .map_err(|_| clear_exc(env, "jni aad array failed"))?;
                    let j_pt = env
                        .byte_array_from_slice(plaintext)
                        .map_err(|_| clear_exc(env, "jni plaintext array failed"))?;
                    let call_res = env.call_static_method(
                        &rt.keystore_class,
                        "encrypt",
                        "(Ljava/lang/String;[B[B)[B",
                        &[
                            JValue::Object(&j_alias),
                            JValue::Object(&j_aad),
                            JValue::Object(&j_pt),
                        ],
                    );
                    let zeros = vec![0_i8; plaintext.len()];
                    let val = match call_res {
                        Ok(v) => {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort zeroization of JNI plaintext byte array"
                            )]
                            let _ = env.set_byte_array_region(&j_pt, 0, &zeros);
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "ensure zeroization never leaves a pending JVM exception"
                            )]
                            let _ = env.exception_clear();
                            v
                        }
                        Err(_) => {
                            let err = clear_exc(env, "AndroidKeystoreHelper.encrypt failed");
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort zeroization of JNI plaintext byte array after clearing exception"
                            )]
                            let _ = env.set_byte_array_region(&j_pt, 0, &zeros);
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "ensure zeroization never leaves a pending JVM exception"
                            )]
                            let _ = env.exception_clear();
                            return Err(LocalJniErr(err));
                        }
                    };
                    let obj = val
                        .l()
                        .map_err(|_| clear_exc(env, "encrypt returned non-object"))?;
                    if obj.is_null() {
                        return Err(LocalJniErr("encrypt returned null".to_owned()));
                    }
                    let out_arr = JByteArray::from(obj);
                    env.convert_byte_array(&out_arr).map_err(|_| {
                        LocalJniErr(clear_exc(env, "read encrypted byte array failed"))
                    })
                },
            )
            .map_err(|e| PreviewRingError::Keystore(e.0))?;
        let _ = write_sealed_preview_ring_file(&rt.files_dir, &sealed)?;
        Ok(())
    }

    pub fn wipe_preview_ring_sync() {
        let Some(rt) = ANDROID_PUSH_RT.get() else {
            return;
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort unlink of preview ring before deleting keystore alias"
        )]
        let _ = remove_sealed_preview_ring_file(&rt.files_dir);
        let Ok(mut env) = rt.jvm.attach_current_thread() else {
            return;
        };
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort deletion of preview ring keystore alias"
        )]
        let _ = env.with_local_frame(JNI_LOCAL_FRAME_CAPACITY, |env| -> Result<(), LocalJniErr> {
            let j_alias = env
                .new_string(PUSH_PREVIEW_KEYSTORE_ALIAS)
                .map_err(|_| clear_exc(env, "jni alias string failed"))?;
            if env
                .call_static_method(
                    &rt.keystore_class,
                    "delete",
                    "(Ljava/lang/String;)V",
                    &[JValue::Object(&j_alias)],
                )
                .is_err()
            {
                let _ = clear_exc(env, "AndroidKeystoreHelper.delete failed");
            }
            Ok(())
        });
    }

    fn decrypt_ring_on_current_env(
        env: &mut JNIEnv<'_>,
        app_context: &JObject<'_>,
        iv: &[u8; 12],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, PreviewRingError> {
        let cached_cls = ANDROID_PUSH_RT.get().map(|rt| &rt.keystore_class);
        let j_alias = env
            .new_string(PUSH_PREVIEW_KEYSTORE_ALIAS)
            .map_err(|_| PreviewRingError::Keystore(clear_exc(env, "jni alias failed")))?;
        let j_aad = env
            .byte_array_from_slice(PUSH_PREVIEW_RING_AAD)
            .map_err(|_| PreviewRingError::Keystore(clear_exc(env, "jni aad failed")))?;
        let j_iv = env
            .byte_array_from_slice(iv)
            .map_err(|_| PreviewRingError::Keystore(clear_exc(env, "jni iv failed")))?;
        let j_ct = env
            .byte_array_from_slice(ciphertext)
            .map_err(|_| PreviewRingError::Keystore(clear_exc(env, "jni ciphertext failed")))?;

        let args = [
            JValue::Object(&j_alias),
            JValue::Object(&j_aad),
            JValue::Object(&j_iv),
            JValue::Object(&j_ct),
        ];

        let val = if let Some(cls_ref) = cached_cls {
            env.call_static_method(cls_ref, "decrypt", "(Ljava/lang/String;[B[B[B)[B", &args)
        } else {
            let cls = match env.find_class("spacekernel/host/AndroidKeystoreHelper") {
                Ok(c) => c,
                Err(_) => {
                    let _ = clear_exc(env, "find_class AndroidKeystoreHelper failed");
                    // Fallback via application context ClassLoader if needed.
                    let loader = env
                        .call_method(
                            app_context,
                            "getClassLoader",
                            "()Ljava/lang/ClassLoader;",
                            &[],
                        )
                        .map_err(|_| {
                            PreviewRingError::Keystore(clear_exc(env, "getClassLoader failed"))
                        })?
                        .l()
                        .map_err(|_| {
                            PreviewRingError::Keystore(clear_exc(env, "getClassLoader non-object"))
                        })?;
                    if loader.is_null() {
                        return Err(PreviewRingError::Keystore(
                            "getClassLoader returned null".into(),
                        ));
                    }
                    let cls_name = env
                        .new_string("spacekernel.host.AndroidKeystoreHelper")
                        .map_err(|_| {
                            PreviewRingError::Keystore(clear_exc(env, "class name string failed"))
                        })?;
                    let loaded = env
                        .call_method(
                            &loader,
                            "loadClass",
                            "(Ljava/lang/String;)Ljava/lang/Class;",
                            &[JValue::Object(&cls_name)],
                        )
                        .map_err(|_| {
                            PreviewRingError::Keystore(clear_exc(env, "loadClass failed"))
                        })?
                        .l()
                        .map_err(|_| {
                            PreviewRingError::Keystore(clear_exc(env, "loadClass non-object"))
                        })?;
                    if loaded.is_null() {
                        return Err(PreviewRingError::Keystore("loadClass returned null".into()));
                    }
                    JClass::from(loaded)
                }
            };
            env.call_static_method(cls, "decrypt", "(Ljava/lang/String;[B[B[B)[B", &args)
        }
        .map_err(|_| {
            PreviewRingError::Keystore(clear_exc(env, "AndroidKeystoreHelper.decrypt failed"))
        })?;

        let obj = val
            .l()
            .map_err(|_| PreviewRingError::Keystore(clear_exc(env, "decrypt non-object")))?;
        if obj.is_null() {
            return Err(PreviewRingError::Keystore("keystore alias missing".into()));
        }
        let out_arr = JByteArray::from(obj);
        let plain =
            Zeroizing::new(env.convert_byte_array(&out_arr).map_err(|_| {
                PreviewRingError::Keystore(clear_exc(env, "read plaintext failed"))
            })?);
        let zeros = vec![0_i8; plain.len()];
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort zeroization of JNI decrypted preview ring array"
        )]
        let _ = env.set_byte_array_region(&out_arr, 0, &zeros);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "ensure zeroization never leaves a pending JVM exception before subsequent JNI calls"
        )]
        let _ = env.exception_clear();
        Ok(plain)
    }

    fn decrypt_push_hint_headless(
        env: &mut JNIEnv<'_>,
        app_context: &JObject<'_>,
        frame_bytes: &JByteArray<'_>,
    ) -> AndroidPushDecryptResult {
        if app_context.is_null() || frame_bytes.is_null() {
            return AndroidPushDecryptResult::Tickle {
                pin_id_hex: String::new(),
            };
        }
        let outcome = env.with_local_frame(
            JNI_LOCAL_FRAME_CAPACITY,
            |env| -> Result<AndroidPushDecryptResult, LocalJniErr> {
                let Ok(raw_len) = env.get_array_length(frame_bytes) else {
                    let _ = clear_exc(env, "get_array_length frame_bytes failed");
                    return Ok(AndroidPushDecryptResult::Tickle {
                        pin_id_hex: String::new(),
                    });
                };
                let Ok(frame_len) = usize::try_from(raw_len) else {
                    return Ok(AndroidPushDecryptResult::Tickle {
                        pin_id_hex: String::new(),
                    });
                };
                if frame_len == 0 || frame_len > PUSH_BUCKET_HINT_LARGE_BYTES {
                    return Ok(AndroidPushDecryptResult::Tickle {
                        pin_id_hex: String::new(),
                    });
                }
                let Ok(raw_frame) = env.convert_byte_array(frame_bytes) else {
                    let _ = clear_exc(env, "convert frame_bytes failed");
                    return Ok(AndroidPushDecryptResult::Tickle {
                        pin_id_hex: String::new(),
                    });
                };
                let fallback = tickle_fallback_for_frame(&raw_frame);
                let Ok(files_dir) = resolve_files_dir_from_context(env, app_context) else {
                    return Ok(fallback);
                };
                let Ok(Some(sealed_blob)) = read_sealed_preview_ring_file(&files_dir) else {
                    return Ok(fallback);
                };
                let Ok((iv, ciphertext)) = split_sealed_preview_ring_blob(&sealed_blob) else {
                    return Ok(fallback);
                };
                let Ok(plain_ring) = decrypt_ring_on_current_env(env, app_context, &iv, ciphertext)
                else {
                    return Ok(fallback);
                };
                Ok(decrypt_android_push_frame(&raw_frame, &plain_ring))
            },
        );
        match outcome {
            Ok(result) => result,
            Err(_) => {
                let _ = clear_exc(env, "decrypt_push_hint_headless local frame failed");
                AndroidPushDecryptResult::Tickle {
                    pin_id_hex: String::new(),
                }
            }
        }
    }

    pub(super) fn read_kotlin_subscription_state() -> Option<(PendingSubscriptionAction, i64)> {
        let rt = ANDROID_PUSH_RT.get()?;
        let helper_cls = rt.unified_push_class.as_ref()?;
        let mut env = rt.jvm.attach_current_thread().ok()?;
        env.with_local_frame(
            JNI_LOCAL_FRAME_CAPACITY,
            |env| -> Result<Option<(PendingSubscriptionAction, i64)>, LocalJniErr> {
                let val = match env.call_static_method(
                    helper_cls,
                    "getSubscriptionStateJson",
                    "(Landroid/content/Context;)Ljava/lang/String;",
                    &[JValue::Object(rt.app_context.as_obj())],
                ) {
                    Ok(val) => val,
                    Err(_) => {
                        let _ = clear_exc(env, "getSubscriptionStateJson failed");
                        return Ok(None);
                    }
                };
                let obj = match val.l() {
                    Ok(obj) if !obj.is_null() => obj,
                    Ok(_) => return Ok(None),
                    Err(_) => {
                        let _ = clear_exc(env, "getSubscriptionStateJson non-object");
                        return Ok(None);
                    }
                };
                let jstr = JString::from(obj);
                let raw_str: String = match env.get_string(&jstr) {
                    Ok(raw) => raw.into(),
                    Err(_) => {
                        let _ = clear_exc(env, "read subscription state json string failed");
                        return Ok(None);
                    }
                };
                Ok(parse_kotlin_subscription_state_json(&raw_str))
            },
        )
        .ok()
        .flatten()
    }

    pub(super) fn jni_ack_subscription_synced(generation: i64) -> bool {
        let Some(rt) = ANDROID_PUSH_RT.get() else {
            return false;
        };
        let Some(ref helper_cls) = rt.unified_push_class else {
            return false;
        };
        let Ok(mut env) = rt.jvm.attach_current_thread() else {
            return false;
        };
        env.with_local_frame(
            JNI_LOCAL_FRAME_CAPACITY,
            |env| -> Result<bool, LocalJniErr> {
                match env.call_static_method(
                    helper_cls,
                    "ackSubscriptionSynced",
                    "(Landroid/content/Context;J)Z",
                    &[
                        JValue::Object(rt.app_context.as_obj()),
                        JValue::Long(generation),
                    ],
                ) {
                    Ok(val) => Ok(val.z().unwrap_or(false)),
                    Err(_) => {
                        let _ = clear_exc(env, "UnifiedPushHelper.ackSubscriptionSynced failed");
                        Ok(false)
                    }
                }
            },
        )
        .unwrap_or(false)
    }

    pub fn jni_set_foreground_sync_enabled(enabled: bool) -> Result<bool, String> {
        let rt = ANDROID_PUSH_RT
            .get()
            .ok_or_else(|| "android push runtime uninitialized".to_owned())?;
        let Some(ref svc_cls) = rt.background_sync_class else {
            return Ok(false);
        };
        let mut env = rt
            .jvm
            .attach_current_thread()
            .map_err(|_| "attach jvm thread failed".to_owned())?;
        env.with_local_frame(
            JNI_LOCAL_FRAME_CAPACITY,
            |env| -> Result<bool, LocalJniErr> {
                let val = env
                    .call_static_method(
                        svc_cls,
                        "setEnabled",
                        "(Landroid/content/Context;Z)Z",
                        &[
                            JValue::Object(rt.app_context.as_obj()),
                            JValue::Bool(if enabled { JNI_TRUE } else { JNI_FALSE }),
                        ],
                    )
                    .map_err(|_| clear_exc(env, "BackgroundSyncService.setEnabled failed"))?;
                Ok(val.z().unwrap_or(false))
            },
        )
        .map_err(|e| e.0)
    }

    pub fn jni_list_distributors() -> Result<AndroidPushDistributorsStatus, String> {
        let rt = ANDROID_PUSH_RT
            .get()
            .ok_or_else(|| "android push runtime uninitialized".to_owned())?;
        let Some(ref helper_cls) = rt.unified_push_class else {
            return Ok(AndroidPushDistributorsStatus::default());
        };
        let mut env = rt
            .jvm
            .attach_current_thread()
            .map_err(|_| "attach jvm thread failed".to_owned())?;
        let raw_json = env
            .with_local_frame(
                JNI_LOCAL_FRAME_CAPACITY,
                |env| -> Result<String, LocalJniErr> {
                    let val = env
                        .call_static_method(
                            helper_cls,
                            "getDistributorsStatusJson",
                            "(Landroid/content/Context;)Ljava/lang/String;",
                            &[JValue::Object(rt.app_context.as_obj())],
                        )
                        .map_err(|_| {
                            clear_exc(env, "UnifiedPushHelper.getDistributorsStatusJson failed")
                        })?;
                    let obj = val
                        .l()
                        .map_err(|_| clear_exc(env, "getDistributorsStatusJson non-string"))?;
                    if obj.is_null() {
                        return Ok("{}".to_owned());
                    }
                    let jstr = JString::from(obj);
                    let out: String = env
                        .get_string(&jstr)
                        .map_err(|_| clear_exc(env, "read distributor status string failed"))?
                        .into();
                    Ok(out)
                },
            )
            .map_err(|e| e.0)?;
        serde_json::from_str::<AndroidPushDistributorsStatus>(&raw_json)
            .map_err(|e| format!("parse android distributor status: {e}"))
    }

    pub fn jni_select_distributor(
        distributor_package: &str,
        vapid_public_key: Option<&str>,
    ) -> Result<bool, String> {
        let rt = ANDROID_PUSH_RT
            .get()
            .ok_or_else(|| "android push runtime uninitialized".to_owned())?;
        let helper_cls = rt
            .unified_push_class
            .as_ref()
            .ok_or_else(|| "UnifiedPushHelper class unavailable".to_owned())?;
        let mut env = rt
            .jvm
            .attach_current_thread()
            .map_err(|_| "attach jvm thread failed".to_owned())?;
        env.with_local_frame(
            JNI_LOCAL_FRAME_CAPACITY,
            |env| -> Result<bool, LocalJniErr> {
                let j_pkg = env
                    .new_string(distributor_package)
                    .map_err(|_| clear_exc(env, "jni distributor package string failed"))?;
                let j_vapid: JObject<'_> = match vapid_public_key {
                    Some(key) => env
                        .new_string(key)
                        .map_err(|_| clear_exc(env, "jni vapid string failed"))?
                        .into(),
                    None => JObject::null(),
                };
                let val = env
                    .call_static_method(
                        helper_cls,
                        "registerWithDistributor",
                        "(Landroid/content/Context;Ljava/lang/String;Ljava/lang/String;)Z",
                        &[
                            JValue::Object(rt.app_context.as_obj()),
                            JValue::Object(&j_pkg),
                            JValue::Object(&j_vapid),
                        ],
                    )
                    .map_err(|_| {
                        clear_exc(env, "UnifiedPushHelper.registerWithDistributor failed")
                    })?;
                Ok(val.z().unwrap_or(false))
            },
        )
        .map_err(|e| e.0)
    }

    pub fn jni_unregister_distributor() -> Result<bool, String> {
        let rt = ANDROID_PUSH_RT
            .get()
            .ok_or_else(|| "android push runtime uninitialized".to_owned())?;
        let helper_cls = rt
            .unified_push_class
            .as_ref()
            .ok_or_else(|| "UnifiedPushHelper class unavailable".to_owned())?;
        let mut env = rt
            .jvm
            .attach_current_thread()
            .map_err(|_| "attach jvm thread failed".to_owned())?;
        env.with_local_frame(
            JNI_LOCAL_FRAME_CAPACITY,
            |env| -> Result<bool, LocalJniErr> {
                let val = env
                    .call_static_method(
                        helper_cls,
                        "unregister",
                        "(Landroid/content/Context;)Z",
                        &[JValue::Object(rt.app_context.as_obj())],
                    )
                    .map_err(|_| clear_exc(env, "UnifiedPushHelper.unregister failed"))?;
                Ok(val.z().unwrap_or(false))
            },
        )
        .map_err(|e| e.0)
    }

    pub fn jni_request_notification_permission() -> Result<String, String> {
        let rt = ANDROID_PUSH_RT
            .get()
            .ok_or_else(|| "android push runtime uninitialized".to_owned())?;
        let helper_cls = rt
            .unified_push_class
            .as_ref()
            .ok_or_else(|| "UnifiedPushHelper class unavailable".to_owned())?;
        let mut env = rt
            .jvm
            .attach_current_thread()
            .map_err(|_| "attach jvm thread failed".to_owned())?;
        env.with_local_frame(
            JNI_LOCAL_FRAME_CAPACITY,
            |env| -> Result<String, LocalJniErr> {
                let val = env
                    .call_static_method(
                        helper_cls,
                        "requestNotificationPermission",
                        "(Landroid/content/Context;)Ljava/lang/String;",
                        &[JValue::Object(rt.app_context.as_obj())],
                    )
                    .map_err(|_| {
                        clear_exc(
                            env,
                            "UnifiedPushHelper.requestNotificationPermission failed",
                        )
                    })?;
                let obj = val
                    .l()
                    .map_err(|_| clear_exc(env, "requestNotificationPermission non-string"))?;
                if obj.is_null() {
                    return Ok("unavailable".to_owned());
                }
                let jstr = JString::from(obj);
                let status: String = env
                    .get_string(&jstr)
                    .map_err(|_| clear_exc(env, "read permission status failed"))?
                    .into();
                Ok(status)
            },
        )
        .map_err(|e| e.0)
    }

    pub fn jni_open_battery_settings() -> Result<bool, String> {
        let rt = ANDROID_PUSH_RT
            .get()
            .ok_or_else(|| "android push runtime uninitialized".to_owned())?;
        let helper_cls = rt
            .unified_push_class
            .as_ref()
            .ok_or_else(|| "UnifiedPushHelper class unavailable".to_owned())?;
        let mut env = rt
            .jvm
            .attach_current_thread()
            .map_err(|_| "attach jvm thread failed".to_owned())?;
        env.with_local_frame(
            JNI_LOCAL_FRAME_CAPACITY,
            |env| -> Result<bool, LocalJniErr> {
                let val = env
                    .call_static_method(
                        helper_cls,
                        "openBatteryOptimizationSettings",
                        "(Landroid/content/Context;)Z",
                        &[JValue::Object(rt.app_context.as_obj())],
                    )
                    .map_err(|_| {
                        clear_exc(
                            env,
                            "UnifiedPushHelper.openBatteryOptimizationSettings failed",
                        )
                    })?;
                Ok(val.z().unwrap_or(false))
            },
        )
        .map_err(|e| e.0)
    }

    /// Stateless headless push hint decryptor JNI entrypoint.
    ///
    /// Reads ONLY the independent Android Keystore-wrapped `push_preview_ring_v1.bin` file
    /// and never opens SQLite, `LocalNode`, `node-bootstrap`, or `MainActivity`.
    // SAFETY: Exported symbol matches `spacekernel.host.UnifiedPushHelper.nativeDecryptPushHint`.
    // All JNI arguments are validated for null before dereference and panics are caught before
    // crossing the FFI boundary.
    #[allow(
        unsafe_code,
        reason = "JNI exported entry point required by Android headless push decryption bridge"
    )]
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_spacekernel_host_UnifiedPushHelper_nativeDecryptPushHint<'local>(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        app_context: JObject<'local>,
        frame_bytes: JByteArray<'local>,
    ) -> jstring {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let outcome = decrypt_push_hint_headless(&mut env, &app_context, &frame_bytes);
            let json_text = serde_json::to_string(&outcome)
                .unwrap_or_else(|_| r#"{"kind":"tickle","pinIdHex":""}"#.to_owned());
            match env.new_string(&json_text) {
                Ok(jstr) => jstr.into_raw(),
                Err(_) => {
                    let _ = clear_exc(&mut env, "allocate decrypt result jstring failed");
                    std::ptr::null_mut()
                }
            }
        }))
        .unwrap_or(std::ptr::null_mut())
    }

    /// Receives a new push endpoint and encryption keys from `UnifiedPushHelper`.
    // SAFETY: Exported symbol matches `spacekernel.host.UnifiedPushHelper.nativeOnUnifiedPushEndpoint`.
    // All JNI arguments are null-checked and panics are caught before crossing the FFI boundary.
    #[allow(
        unsafe_code,
        reason = "JNI exported entry point required by Android push endpoint callback"
    )]
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_spacekernel_host_UnifiedPushHelper_nativeOnUnifiedPushEndpoint<
        'local,
    >(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        endpoint: JString<'local>,
        p256dh: JString<'local>,
        auth: JString<'local>,
        use_vapid: jboolean,
        generation: jlong,
    ) -> jboolean {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            if endpoint.is_null() || p256dh.is_null() || auth.is_null() {
                return JNI_FALSE;
            }
            let Ok(ep) = env.get_string(&endpoint).map(String::from) else {
                let _ = clear_exc(&mut env, "read endpoint string failed");
                return JNI_FALSE;
            };
            let Ok(pk) = env.get_string(&p256dh).map(String::from) else {
                let _ = clear_exc(&mut env, "read p256dh string failed");
                return JNI_FALSE;
            };
            let Ok(au) = env.get_string(&auth).map(String::from) else {
                let _ = clear_exc(&mut env, "read auth string failed");
                return JNI_FALSE;
            };
            if handle_native_endpoint_update(ep, pk, au, use_vapid != JNI_FALSE, generation) {
                JNI_TRUE
            } else {
                JNI_FALSE
            }
        }))
        .unwrap_or(JNI_FALSE)
    }

    /// Receives an unregistration or registration-failure event from `UnifiedPushHelper`.
    // SAFETY: Exported symbol matches `spacekernel.host.UnifiedPushHelper.nativeOnUnifiedPushUnregistered`.
    // All JNI arguments are null-checked and panics are caught before crossing the FFI boundary.
    #[allow(
        unsafe_code,
        reason = "JNI exported entry point required by Android push unregistration callback"
    )]
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_spacekernel_host_UnifiedPushHelper_nativeOnUnifiedPushUnregistered<
        'local,
    >(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        reason: JString<'local>,
        generation: jlong,
    ) -> jboolean {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let reason_str = if reason.is_null() {
                "unregistered".to_owned()
            } else {
                match env.get_string(&reason) {
                    Ok(s) => s.into(),
                    Err(_) => {
                        let _ = clear_exc(&mut env, "read unregister reason failed");
                        "unregistered".to_owned()
                    }
                }
            };
            if handle_native_unregistered(reason_str, generation) {
                JNI_TRUE
            } else {
                JNI_FALSE
            }
        }))
        .unwrap_or(JNI_FALSE)
    }

    /// Receives a validated local notification route tapped by the user in Android.
    // SAFETY: Exported symbol matches `spacekernel.host.UnifiedPushHelper.nativeOnNotificationRoute`.
    // All JNI arguments are null-checked and panics are caught before crossing the FFI boundary.
    #[allow(
        unsafe_code,
        reason = "JNI exported entry point required by Android notification route callback"
    )]
    #[unsafe(no_mangle)]
    pub extern "system" fn Java_spacekernel_host_UnifiedPushHelper_nativeOnNotificationRoute<
        'local,
    >(
        mut env: JNIEnv<'local>,
        _class: JClass<'local>,
        route_ref: JString<'local>,
    ) -> jboolean {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            if route_ref.is_null() {
                return JNI_FALSE;
            }
            let Ok(route) = env.get_string(&route_ref).map(String::from) else {
                let _ = clear_exc(&mut env, "read route_ref string failed");
                return JNI_FALSE;
            };
            if record_notification_route(&route) {
                JNI_TRUE
            } else {
                JNI_FALSE
            }
        }))
        .unwrap_or(JNI_FALSE)
    }
}

#[cfg(test)]
mod tests {
    use blind_push::{
        HintKind, NotificationHintV1, PUSH_BUCKET_HINT_LARGE_BYTES, PUSH_BUCKET_HINT_SMALL_BYTES,
        PUSH_BUCKET_TICKLE_BYTES, PushFrameV1, wrap_blind_notify_hint_plaintext,
    };
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{XChaCha20Poly1305, XNonce};
    use serde_json::json;

    use super::*;

    fn make_encrypted_hint_frame(
        mailbox_id: [u8; 32],
        pin_id: [u8; 32],
        key: &[u8; 32],
        aad: &[u8; 32],
        nonce: [u8; 24],
        hint: &NotificationHintV1,
    ) -> Vec<u8> {
        let plain = wrap_blind_notify_hint_plaintext(hint);
        let cipher = XChaCha20Poly1305::new(key.into());
        let ct = cipher
            .encrypt(XNonce::from_slice(&nonce), Payload { msg: &plain, aad })
            .expect("encrypt hint");
        PushFrameV1::pack_hint_or_downgrade(mailbox_id, pin_id, nonce, &ct)
    }

    #[test]
    fn preview_ring_binary_codec_round_trips_and_validates_strict_framing() {
        let account_hash = compute_account_id_hash("deadbeef");
        let entries = vec![
            PreviewRingEntry {
                mailbox_id: [0x11; 32],
                notify_aead_key: Zeroizing::new([0x22; 32]),
                envelope_aad: [0x33; 32],
            },
            PreviewRingEntry {
                mailbox_id: [0x44; 32],
                notify_aead_key: Zeroizing::new([0x55; 32]),
                envelope_aad: [0x66; 32],
            },
        ];

        let encoded = encode_preview_ring(account_hash, &entries).expect("encode ring");
        assert_eq!(
            encoded.len(),
            PUSH_PREVIEW_RING_HEADER_BYTES + 2 * PUSH_PREVIEW_RING_ENTRY_BYTES
        );
        assert_eq!(&encoded[0..4], b"SKPR");
        assert_eq!(encoded[4], 1);
        assert_eq!(&encoded[5..37], &account_hash);
        assert_eq!(&encoded[37..41], &2u32.to_be_bytes());

        let decoded = decode_preview_ring(&encoded).expect("decode ring");
        assert_eq!(decoded.account_id_hash, account_hash);
        assert_eq!(decoded.entries, entries);

        // Debug representation must redact key material.
        let dbg_str = format!("{:?}", decoded.entries[0]);
        assert!(dbg_str.contains("[REDACTED]"));
        assert!(!dbg_str.contains(&hex::encode([0x22; 32])));

        // Bad magic rejected.
        let mut bad_magic = encoded.to_vec();
        bad_magic[0] = b'X';
        assert_eq!(
            decode_preview_ring(&bad_magic),
            Err(PreviewRingError::InvalidMagic)
        );

        // Bad version rejected.
        let mut bad_ver = encoded.to_vec();
        bad_ver[4] = 2;
        assert_eq!(
            decode_preview_ring(&bad_ver),
            Err(PreviewRingError::UnsupportedVersion)
        );

        // Truncated header rejected.
        assert_eq!(
            decode_preview_ring(&encoded[..20]),
            Err(PreviewRingError::Truncated)
        );

        // Truncated entry rejected.
        assert_eq!(
            decode_preview_ring(&encoded[..encoded.len() - 1]),
            Err(PreviewRingError::Truncated)
        );

        // Trailing byte rejected.
        let mut trailing = encoded.to_vec();
        trailing.push(0x00);
        assert_eq!(
            decode_preview_ring(&trailing),
            Err(PreviewRingError::TrailingBytes)
        );

        // Excessive declared entry count rejected.
        let mut huge_count = encoded.to_vec();
        huge_count[37..41].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(
            decode_preview_ring(&huge_count),
            Err(PreviewRingError::TooManyEntries)
        );

        // Account mismatch rejected.
        let other_hash = compute_account_id_hash("cafebabe");
        assert_eq!(
            decode_preview_ring_for_account(&encoded, Some(&other_hash)),
            Err(PreviewRingError::AccountMismatch)
        );
        assert!(decode_preview_ring_for_account(&encoded, Some(&account_hash)).is_ok());
    }

    #[test]
    fn decrypt_android_push_frame_handles_hint_tickle_large_bucket_and_fail_closed_cases() {
        let account_hash = compute_account_id_hash("account-1");
        let mailbox_a = [0x11; 32];
        let key_a = [0x22; 32];
        let aad_a = [0x33; 32];
        let pin_id = [0x44; 32];
        let hint_id = [0x55; 16];

        let ring = encode_preview_ring(
            account_hash,
            &[PreviewRingEntry {
                mailbox_id: mailbox_a,
                notify_aead_key: Zeroizing::new(key_a),
                envelope_aad: aad_a,
            }],
        )
        .expect("encode ring");

        // 1. Tickle frame returns Tickle result with exact pinIdHex.
        let tickle = PushFrameV1::pack_tickle(mailbox_a, pin_id);
        assert_eq!(tickle.len(), PUSH_BUCKET_TICKLE_BYTES);
        assert_eq!(
            decrypt_android_push_frame(&tickle, &ring),
            AndroidPushDecryptResult::Tickle {
                pin_id_hex: hex::encode(pin_id),
            }
        );

        // 2. Small encrypted hint bucket decrypts cleanly.
        let hint = NotificationHintV1::new(
            hint_id,
            [0x66; 32],
            HintKind::Mention,
            "Engineering".to_owned(),
            Some("alerts".to_owned()),
            "Alice".to_owned(),
            "Please check the release build".to_owned(),
            Some("/spaces/abc/chat/alerts".to_owned()),
        )
        .expect("valid hint");
        let small_frame =
            make_encrypted_hint_frame(mailbox_a, pin_id, &key_a, &aad_a, [0x77; 24], &hint);
        assert_eq!(small_frame.len(), PUSH_BUCKET_HINT_SMALL_BYTES);

        let res = decrypt_android_push_frame_for_account(&small_frame, &ring, Some(&account_hash));
        assert_eq!(
            res,
            AndroidPushDecryptResult::Hint {
                hint_id_hex: hex::encode(hint_id),
                title: "Engineering · alerts".to_owned(),
                body: "Alice: Please check the release build".to_owned(),
                route_ref: Some("/spaces/abc/chat/alerts".to_owned()),
                pin_id_hex: hex::encode(pin_id),
            }
        );

        // Verify JSON wire format matches expected camelCase schema.
        let serialized = serde_json::to_value(&res).expect("serialize result");
        assert_eq!(serialized["kind"], "hint");
        assert_eq!(serialized["hintIdHex"], hex::encode(hint_id));
        assert_eq!(serialized["title"], "Engineering · alerts");
        assert_eq!(serialized["body"], "Alice: Please check the release build");
        assert_eq!(serialized["routeRef"], "/spaces/abc/chat/alerts");
        assert_eq!(serialized["pinIdHex"], hex::encode(pin_id));

        // 3. Large encrypted hint bucket (> 420B plaintext) also decrypts cleanly.
        let long_hint = NotificationHintV1::new(
            hint_id,
            [0x66; 32],
            HintKind::GroupMessage,
            "A".repeat(64),
            Some("B".repeat(64)),
            "C".repeat(64),
            "D".repeat(180),
            Some(format!("/spaces/{}/chat", "e".repeat(80))),
        )
        .expect("valid large hint");
        let large_frame =
            make_encrypted_hint_frame(mailbox_a, pin_id, &key_a, &aad_a, [0x78; 24], &long_hint);
        assert_eq!(large_frame.len(), PUSH_BUCKET_HINT_LARGE_BYTES);
        assert!(matches!(
            decrypt_android_push_frame(&large_frame, &ring),
            AndroidPushDecryptResult::Hint { .. }
        ));

        // 4. Wrong account hash fails closed to Tickle.
        let wrong_account = compute_account_id_hash("account-2");
        assert_eq!(
            decrypt_android_push_frame_for_account(&small_frame, &ring, Some(&wrong_account)),
            AndroidPushDecryptResult::Tickle {
                pin_id_hex: hex::encode(pin_id),
            }
        );

        // 5. Corrupt or empty ring fails closed to Tickle.
        assert_eq!(
            decrypt_android_push_frame(&small_frame, b"corrupt-ring"),
            AndroidPushDecryptResult::Tickle {
                pin_id_hex: hex::encode(pin_id),
            }
        );
        assert_eq!(
            decrypt_android_push_frame(&small_frame, &[]),
            AndroidPushDecryptResult::Tickle {
                pin_id_hex: hex::encode(pin_id),
            }
        );

        // 6. Unknown mailbox fails closed to Tickle.
        let unknown_mb_frame =
            make_encrypted_hint_frame([0x99; 32], pin_id, &key_a, &aad_a, [0x77; 24], &hint);
        assert_eq!(
            decrypt_android_push_frame(&unknown_mb_frame, &ring),
            AndroidPushDecryptResult::Tickle {
                pin_id_hex: hex::encode(pin_id),
            }
        );

        // 7. Tampered ciphertext fails AEAD check and falls back to Tickle.
        let mut tampered = small_frame.clone();
        tampered[100] ^= 0xFF;
        assert_eq!(
            decrypt_android_push_frame(&tampered, &ring),
            AndroidPushDecryptResult::Tickle {
                pin_id_hex: hex::encode(pin_id),
            }
        );

        // 8. Non-zero padding fails closed to Tickle with empty pin_id_hex.
        let mut bad_pad = small_frame.clone();
        let last = bad_pad.len() - 1;
        bad_pad[last] = 0x01;
        assert_eq!(
            decrypt_android_push_frame(&bad_pad, &ring),
            AndroidPushDecryptResult::Tickle {
                pin_id_hex: String::new(),
            }
        );

        // 9. Malformed / truncated input fails closed safely.
        assert_eq!(
            decrypt_android_push_frame(b"short", &ring),
            AndroidPushDecryptResult::Tickle {
                pin_id_hex: String::new(),
            }
        );
    }

    #[test]
    fn format_notification_hint_produces_plain_end_user_copy() {
        let cases = [
            (
                HintKind::DirectMessage,
                "Personal",
                None,
                "Bob",
                "",
                "Personal",
                "New message from Bob",
            ),
            (
                HintKind::Mention,
                "Team",
                Some("design"),
                "Carol",
                "",
                "Team · design",
                "Carol mentioned you",
            ),
            (
                HintKind::InviteOrControl,
                "Studio",
                None,
                "Dana",
                "",
                "Studio",
                "Invitation from Dana",
            ),
            (
                HintKind::InviteOrControl,
                "Studio",
                None,
                "",
                "",
                "Studio",
                "New invitation",
            ),
            (
                HintKind::GroupMessage,
                "General",
                None,
                "",
                "Meeting moved to 3pm",
                "General",
                "Meeting moved to 3pm",
            ),
            (
                HintKind::DirectMessage,
                "Space",
                None,
                "",
                "",
                "Space",
                "New message",
            ),
        ];

        for (kind, space, ch, sender, excerpt, exp_title, exp_body) in cases {
            let hint = NotificationHintV1::new(
                [1; 16],
                [2; 32],
                kind,
                space.to_owned(),
                ch.map(str::to_owned),
                sender.to_owned(),
                excerpt.to_owned(),
                None,
            )
            .expect("valid hint");
            let (title, body) = format_notification_hint(&hint);
            assert_eq!(title, exp_title);
            assert_eq!(body, exp_body);
        }
    }

    #[test]
    fn route_package_and_vapid_validators_enforce_strict_bounds() {
        assert_eq!(
            sanitize_android_route_ref(Some("/spaces/ab12/chat/general?msg=42")),
            Some("/spaces/ab12/chat/general?msg=42".to_owned())
        );
        assert_eq!(
            sanitize_android_route_ref(Some("https://evil.example/x")),
            None
        );
        assert_eq!(
            sanitize_android_route_ref(Some("javascript:alert(1)")),
            None
        );
        assert_eq!(sanitize_android_route_ref(Some("//evil.example/x")), None);
        assert_eq!(sanitize_android_route_ref(Some("/spaces/../secret")), None);
        assert_eq!(sanitize_android_route_ref(Some("/spaces/\nfoo")), None);
        assert_eq!(sanitize_android_route_ref(Some("")), None);
        assert_eq!(sanitize_android_route_ref(None), None);

        assert_eq!(
            validate_android_package_name("io.heckel.ntfy").unwrap(),
            "io.heckel.ntfy"
        );
        assert!(validate_android_package_name("").is_err());
        assert!(validate_android_package_name("single").is_err());
        assert!(validate_android_package_name("com.bad..pkg").is_err());
        assert!(validate_android_package_name("com.bad/pkg").is_err());
        assert!(validate_android_package_name("com.1bad.pkg").is_err());

        let mut uncompressed = [0u8; 65];
        uncompressed[0] = 0x04;
        for (i, b) in uncompressed[1..].iter_mut().enumerate() {
            *b = u8::try_from((i + 1) % 251).unwrap();
        }
        let hex_key = hex::encode(uncompressed);
        let b64_key = URL_SAFE_NO_PAD.encode(uncompressed);
        assert_eq!(b64_key.len(), 87);
        assert_eq!(
            normalize_vapid_public_key_for_unifiedpush(Some(&hex_key)).unwrap(),
            Some(b64_key.clone())
        );
        assert_eq!(
            normalize_vapid_public_key_for_unifiedpush(Some(&b64_key)).unwrap(),
            Some(b64_key)
        );
        assert_eq!(
            normalize_vapid_public_key_for_unifiedpush(None).unwrap(),
            None
        );
        assert_eq!(
            normalize_vapid_public_key_for_unifiedpush(Some("   ")).unwrap(),
            None
        );
        // Compressed / wrong prefix rejected.
        let mut bad_prefix = uncompressed;
        bad_prefix[0] = 0x02;
        assert!(
            normalize_vapid_public_key_for_unifiedpush(Some(&hex::encode(bad_prefix))).is_err()
        );
        assert!(normalize_vapid_public_key_for_unifiedpush(Some("not-a-key")).is_err());
    }

    #[test]
    fn sealed_blob_split_and_atomic_file_io_enforce_permissions_and_bounds() {
        assert!(split_sealed_preview_ring_blob(&[0u8; 27]).is_err());
        let valid_blob = vec![0xAB; ANDROID_GCM_IV_BYTES + ANDROID_GCM_TAG_BYTES + 41];
        let (iv, ct) = split_sealed_preview_ring_blob(&valid_blob).expect("split valid");
        assert_eq!(iv, [0xAB; 12]);
        assert_eq!(ct.len(), ANDROID_GCM_TAG_BYTES + 41);

        let mut rand_suffix = [0u8; 8];
        getrandom::fill(&mut rand_suffix).expect("random dir suffix");
        let tmp_dir = std::env::temp_dir().join(format!(
            "space-android-push-test-{}",
            hex::encode(rand_suffix)
        ));
        fs::create_dir_all(&tmp_dir).expect("create temp dir");

        // Missing file returns Ok(None).
        assert_eq!(read_sealed_preview_ring_file(&tmp_dir).unwrap(), None);

        // Atomic write creates 0o600 file and reads back identically.
        let written_path =
            write_sealed_preview_ring_file(&tmp_dir, &valid_blob).expect("write sealed ring");
        assert_eq!(written_path, tmp_dir.join(PUSH_PREVIEW_RING_FILENAME));
        assert_eq!(
            read_sealed_preview_ring_file(&tmp_dir).unwrap(),
            Some(valid_blob.clone())
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&written_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            // Overly permissive file must be rejected fail-closed.
            fs::set_permissions(&written_path, fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(
                read_sealed_preview_ring_file(&tmp_dir),
                Err(PreviewRingError::UnsafeFilePermissions)
            );
            fs::set_permissions(&written_path, fs::Permissions::from_mode(0o600)).unwrap();
        }

        // Atomic overwrite replaces cleanly.
        let updated_blob = vec![0xCD; ANDROID_GCM_IV_BYTES + ANDROID_GCM_TAG_BYTES + 137];
        write_sealed_preview_ring_file(&tmp_dir, &updated_blob).expect("overwrite ring");
        assert_eq!(
            read_sealed_preview_ring_file(&tmp_dir).unwrap(),
            Some(updated_blob)
        );

        // Delete is idempotent.
        remove_sealed_preview_ring_file(&tmp_dir).expect("remove ring");
        remove_sealed_preview_ring_file(&tmp_dir).expect("remove ring again");
        assert_eq!(read_sealed_preview_ring_file(&tmp_dir).unwrap(), None);

        // Symlink at target path must be rejected fail-closed.
        #[cfg(unix)]
        {
            let target_other = tmp_dir.join("other.bin");
            fs::write(&target_other, &valid_blob).unwrap();
            std::os::unix::fs::symlink(&target_other, tmp_dir.join(PUSH_PREVIEW_RING_FILENAME))
                .unwrap();
            assert_eq!(
                read_sealed_preview_ring_file(&tmp_dir),
                Err(PreviewRingError::UnsafeFilePermissions)
            );
        }

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn host_command_classification_covers_all_lifecycle_transitions() {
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
            "remove_space",
            "claim_invitation",
        ] {
            assert_eq!(
                classify_android_push_command(cmd, Some(7), &json!({})),
                AndroidPushCommandEffect::SyncNode(7),
                "expected SyncNode for {cmd}"
            );
        }

        assert_eq!(
            classify_android_push_command("open_node", None, &json!(42)),
            AndroidPushCommandEffect::SyncNode(42)
        );

        for cmd in [
            "close_node",
            "close_accounts_workspace",
            "set_active_account",
            "reopen_account",
        ] {
            assert_eq!(
                classify_android_push_command(cmd, Some(7), &json!({})),
                AndroidPushCommandEffect::WipeRing,
                "expected WipeRing for {cmd}"
            );
        }

        assert_eq!(
            classify_android_push_command(
                "update_client_preferences",
                None,
                &json!({ "network": { "androidForegroundSyncEnabled": true } }),
            ),
            AndroidPushCommandEffect::SyncForegroundService(true)
        );
        assert_eq!(
            classify_android_push_command(
                "update_client_preferences",
                None,
                &json!({ "network": { "androidForegroundSyncEnabled": false } }),
            ),
            AndroidPushCommandEffect::SyncForegroundService(false)
        );

        // open_accounts_workspace with active open node + foreground sync enabled
        let ws_open = json!({
            "activeAccountId": "acc-2",
            "accounts": [
                { "accountId": "acc-1", "nodeState": { "kind": "closed" } },
                { "accountId": "acc-2", "nodeState": { "kind": "open", "nodeId": 99 } }
            ],
            "preferences": { "network": { "androidForegroundSyncEnabled": true } }
        });
        assert_eq!(
            classify_android_push_command("open_accounts_workspace", None, &ws_open),
            AndroidPushCommandEffect::SyncWorkspace {
                wipe_first: false,
                active_node_id: Some(99),
                foreground_sync_enabled: Some(true),
            }
        );

        // open_accounts_workspace when active account failed / closed yields active_node_id = None
        let ws_failed = json!({
            "activeAccountId": "acc-1",
            "accounts": [
                { "accountId": "acc-1", "nodeState": { "kind": "failed" } }
            ],
            "preferences": { "network": { "androidForegroundSyncEnabled": false } }
        });
        assert_eq!(
            classify_android_push_command("open_accounts_workspace", None, &ws_failed),
            AndroidPushCommandEffect::SyncWorkspace {
                wipe_first: false,
                active_node_id: None,
                foreground_sync_enabled: Some(false),
            }
        );

        // remove_account wipes removed account's ring first, then reconciles remaining active node
        assert_eq!(
            classify_android_push_command("remove_account", None, &ws_open),
            AndroidPushCommandEffect::SyncWorkspace {
                wipe_first: true,
                active_node_id: Some(99),
                foreground_sync_enabled: Some(true),
            }
        );
        assert_eq!(
            classify_android_push_command("remove_account", None, &ws_failed),
            AndroidPushCommandEffect::SyncWorkspace {
                wipe_first: true,
                active_node_id: None,
                foreground_sync_enabled: Some(false),
            }
        );

        assert_eq!(
            classify_android_push_command("node_status", Some(7), &json!({})),
            AndroidPushCommandEffect::None
        );
    }

    #[test]
    fn notification_route_queue_accepts_safe_routes_and_drops_unsafe_ones() {
        let _ = take_pending_notification_route();
        assert!(!record_notification_route("https://evil.example/phish"));
        assert_eq!(take_pending_notification_route(), None);
        assert!(!record_notification_route("/spaces/../escape"));
        assert_eq!(take_pending_notification_route(), None);

        // Even before AppHandle is registered, recording returns true once cached in Rust so
        // Kotlin removes KEY_PENDING_ROUTE and never replays it on later normal launches.
        assert!(record_notification_route("/spaces/abc/chat/general"));
        assert_eq!(
            take_pending_notification_route(),
            Some("/spaces/abc/chat/general".to_owned())
        );
        assert_eq!(take_pending_notification_route(), None);
    }

    #[test]
    fn subscription_queue_generation_fencing_prevents_stale_clobbers() {
        let mut state = AndroidPushHostBridgeState::default();
        let target_a = PushDeviceTargetInput {
            endpoint: "https://push.example/a".to_owned(),
            p256dh: "p256-a".to_owned(),
            auth: "auth-a".to_owned(),
            use_vapid: false,
        };
        let target_b = PushDeviceTargetInput {
            endpoint: "https://push.example/b".to_owned(),
            p256dh: "p256-b".to_owned(),
            auth: "auth-b".to_owned(),
            use_vapid: true,
        };

        let gen1 = state
            .enqueue_subscription(
                PendingSubscriptionAction::Update(target_a.clone()),
                Some(10),
            )
            .expect("gen 10 enqueues");
        let gen2 = state
            .enqueue_subscription(PendingSubscriptionAction::Clear, Some(11))
            .expect("gen 11 enqueues");
        assert!(gen2 > gen1);

        // Out-of-order stale live JNI callback (gen 10 < max_seen 11) MUST be rejected.
        assert_eq!(
            state.enqueue_subscription(
                PendingSubscriptionAction::Update(target_a.clone()),
                Some(10),
            ),
            None
        );
        assert_eq!(
            state.pending_subscription.as_ref().map(|s| &s.action),
            Some(&PendingSubscriptionAction::Clear)
        );

        // Stale in-flight RPC completion for gen1 MUST NOT clobber newer Clear (gen2).
        assert!(!state.mark_subscription_synced(1, gen1, Some(10)));
        assert_eq!(
            state.pending_subscription.as_ref().map(|s| &s.action),
            Some(&PendingSubscriptionAction::Clear)
        );

        // Stale Kotlin cached read with older or equal generation MUST NOT overwrite newer live event.
        assert_eq!(
            state.enqueue_rehydrated_kotlin_subscription(
                1,
                PendingSubscriptionAction::Update(target_a),
                10,
            ),
            None
        );
        assert_eq!(
            state.enqueue_rehydrated_kotlin_subscription(
                1,
                PendingSubscriptionAction::Update(target_b.clone()),
                11,
            ),
            None
        );

        // Newer Kotlin generation replaces pending cleanly.
        let gen3 = state
            .enqueue_rehydrated_kotlin_subscription(
                1,
                PendingSubscriptionAction::Update(target_b.clone()),
                12,
            )
            .expect("newer kotlin generation enqueues");
        assert!(gen3 > gen2);
        assert!(!state.mark_subscription_synced(1, gen2, Some(11)));
        assert!(state.mark_subscription_synced(1, gen3, Some(12)));
        assert!(state.pending_subscription.is_none());

        // Same node & same Kotlin generation is deduplicated once synced.
        assert_eq!(
            state.enqueue_rehydrated_kotlin_subscription(
                1,
                PendingSubscriptionAction::Update(target_b.clone()),
                12,
            ),
            None
        );
        // Different node (account switch / new open) MUST rehydrate the cached endpoint at the same max_seen gen.
        let gen4 = state
            .enqueue_rehydrated_kotlin_subscription(
                2,
                PendingSubscriptionAction::Update(target_b),
                12,
            )
            .expect("new node rehydrates cached endpoint");
        assert!(gen4 > gen3);
    }

    #[test]
    fn atomic_kotlin_subscription_state_json_parses_all_states_and_fails_closed() {
        assert_eq!(
            parse_kotlin_subscription_state_json(r#"{"state":"unregistered","generation":7}"#),
            Some((PendingSubscriptionAction::Clear, 7))
        );
        assert_eq!(
            parse_kotlin_subscription_state_json(
                r#"{"state":"endpoint","generation":8,"endpoint":"https://push.example/ep","p256dh":"pk","auth":"au","useVapid":true}"#
            ),
            Some((
                PendingSubscriptionAction::Update(PushDeviceTargetInput {
                    endpoint: "https://push.example/ep".to_owned(),
                    p256dh: "pk".to_owned(),
                    auth: "au".to_owned(),
                    use_vapid: true,
                }),
                8,
            ))
        );
        assert_eq!(
            parse_kotlin_subscription_state_json(r#"{"state":"none","generation":9}"#),
            None
        );
        // Missing generation, empty endpoint fields, unknown states, and invalid JSON fail closed.
        assert_eq!(
            parse_kotlin_subscription_state_json(r#"{"state":"unregistered"}"#),
            None
        );
        assert_eq!(
            parse_kotlin_subscription_state_json(
                r#"{"state":"endpoint","generation":8,"endpoint":" ","p256dh":"pk","auth":"au"}"#
            ),
            None
        );
        assert_eq!(
            parse_kotlin_subscription_state_json(r#"{"state":"bogus","generation":8}"#),
            None
        );
        assert_eq!(parse_kotlin_subscription_state_json("{invalid"), None);
    }

    #[test]
    fn preview_ring_fence_blocks_stale_writes_across_teardown_wipe_and_account_switch() {
        let mut fence = PreviewRingFenceState::default();
        assert_eq!(fence.begin_sync(1), None);

        assert!(fence.set_active_node(1));
        let epoch_a = fence.begin_sync(1).expect("active node 1 begins sync");
        assert!(fence.is_current(1, epoch_a));

        // Detached sync for inactive node 2 must not disturb active node 1's epoch.
        assert_eq!(fence.begin_sync(2), None);
        assert!(fence.is_current(1, epoch_a));

        // A newer sync on the same node supersedes the older sync.
        let epoch_b = fence.begin_sync(1).expect("second sync supersedes first");
        assert!(!fence.is_current(1, epoch_a));
        assert!(fence.is_current(1, epoch_b));

        // Explicit wipe invalidates in-flight syncs immediately.
        fence.invalidate();
        assert!(!fence.is_current(1, epoch_b));

        // Account switch / node close invalidates previous node's syncs cleanly.
        let epoch_c = fence.begin_sync(1).expect("sync resumes while active");
        assert!(fence.is_current(1, epoch_c));
        assert!(fence.set_active_node(2));
        assert!(!fence.is_current(1, epoch_c));
        assert!(!fence.is_current(2, epoch_c));

        let epoch_d = fence.begin_sync(2).expect("new active node 2 begins sync");
        assert!(fence.is_current(2, epoch_d));

        assert!(fence.set_active_node(0));
        assert!(!fence.is_current(2, epoch_d));
        assert_eq!(fence.begin_sync(2), None);
    }

    #[test]
    fn tickle_fallback_extracts_pin_id_only_for_valid_frames() {
        let pin_id = [0xA5; 32];
        let tickle = PushFrameV1::pack_tickle([0x11; 32], pin_id);
        assert_eq!(
            tickle_fallback_for_frame(&tickle),
            AndroidPushDecryptResult::Tickle {
                pin_id_hex: hex::encode(pin_id),
            }
        );
        assert_eq!(
            tickle_fallback_for_frame(b"invalid-frame"),
            AndroidPushDecryptResult::Tickle {
                pin_id_hex: String::new(),
            }
        );
    }
}
