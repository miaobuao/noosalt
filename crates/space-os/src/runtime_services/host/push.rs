//! Account-level encrypted push preferences, Push Agent / Push Client host administration,
//! and Rust-only preview decryption key-ring assembly.
//!
//! Account-level push preferences (`enabled`, `preview_enabled`, optional `custom_agent_uri`,
//! `muted_domains`, `include_personal_on_third_party`) are persisted strictly inside:
//! 1. The account's deterministic `Personal` Space at `/.spacekernel/push_preferences.json`
//!    (`ManagersOnly`, `VersionedJson` v1).
//! 2. An AEAD-sealed local KV bootstrap cache (`push_preferences_cache_v1`) so cold start
//!    hydrates push client configuration immediately before `Personal` Space finishes syncing.
//!
//! Secret invite tokens and per-domain notification decryption keys (`notify_aead_key`) are
//! NEVER exposed via any `HostAdminOp` JSON response.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::net::IpAddr;
use std::str::FromStr;
use std::sync::{Arc, Mutex as StdMutex, OnceLock, Weak};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use peer_fabric::{
    AccessDomainId, BlindAccessTokenPair, BlindCipherEnvelopeV1, DecodeError, Decoder, EndpointId,
    FabricDataPlane, FabricFacade, SchemaVersion, WireValue,
};
use serde::{Deserialize, Serialize};
use space_fs::{FsBackend, FsError, FsPath, FsWritePolicy};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use super::blind::validate_blind_token_label;
use super::{get_node, get_node_fs, get_node_push_runtime, parse_id_hex, run_on_runtime};
use crate::fs::{
    KERNEL_RESERVED_ROOT_DIR, QuarantineReason, SpaceFsBackend, VersionedJson,
    ensure_managers_only_dir,
};
use crate::runtime_services::driver::PushRuntimePort;
use crate::runtime_services::error::{ClientError, ClientErrorCode};
use crate::runtime_services::model::{
    IssuedPushInviteInfo, MAX_PUSH_AGENT_RULE_BYTES, MAX_PUSH_VAPID_SUBJECT_BYTES,
    PushAgentModeKind, PushAgentPublicStatusInfo, PushClientRuntimeConfig, PushClientStatusInfo,
    PushDeviceTargetInput, PushPreferencesSummary, PushPreviewRingEntry, PushRegistrationStateKind,
    platform_can_assist_offline_sync,
};
use crate::runtime_services::package::ready_personal_space;
use crate::runtime_services::sys_views::SysWatchTopic;

pub const PUSH_PREFERENCES_SPACE_DIR: &str = "/.spacekernel";
pub const PUSH_PREFERENCES_SPACE_PATH: &str = "/.spacekernel/push_preferences.json";
pub const PUSH_PREFERENCES_LOCAL_KV_KEY: &[u8] = b"push_preferences_cache_v1";
pub const MAX_MUTED_DOMAINS: usize = 4_096;

const PUSH_AGENT_URI_PREFIX: &str = "push-agent://v1/";
const PUSH_INVITE_URI_PREFIX: &str = "push-invite://v1/";
const MAX_PUSH_URI_BYTES: usize = 4_096;
const MAX_PUSH_AGENT_ADDRS: usize = 8;
const MAX_PUSH_AGENT_ADDR_BYTES: usize = 256;
const MAX_PUSH_AGENT_LABEL_BYTES: usize = 128;
const MAX_DNS_HOST_BYTES: usize = 253;
const MAX_DNS_LABEL_BYTES: usize = 63;
const MAX_RULE_PATH_PREFIX_BYTES: usize = 256;

/// NIST P-256 prime modulus `p = 2^256 - 2^224 + 2^192 + 2^96 - 1` (little-endian limbs).
const P256_P: [u64; 4] = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];
/// NIST P-256 curve constant `b` (little-endian limbs).
const P256_B: [u64; 4] = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];

fn fp_gte(a: &[u64; 4], b: &[u64; 4]) -> bool {
    for idx in (0..4).rev() {
        if a[idx] != b[idx] {
            return a[idx] > b[idx];
        }
    }
    true
}

fn fp_from_be_bytes(bytes: &[u8; 32]) -> Option<[u64; 4]> {
    let limbs = [
        u64::from_be_bytes([
            bytes[24], bytes[25], bytes[26], bytes[27], bytes[28], bytes[29], bytes[30], bytes[31],
        ]),
        u64::from_be_bytes([
            bytes[16], bytes[17], bytes[18], bytes[19], bytes[20], bytes[21], bytes[22], bytes[23],
        ]),
        u64::from_be_bytes([
            bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15],
        ]),
        u64::from_be_bytes([
            bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
        ]),
    ];
    if fp_gte(&limbs, &P256_P) {
        return None;
    }
    Some(limbs)
}

fn fp_add_raw(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut carry = false;
    for i in 0..4 {
        let (s1, c1) = a[i].overflowing_add(b[i]);
        let (s2, c2) = s1.overflowing_add(u64::from(carry));
        out[i] = s2;
        carry = c1 || c2;
    }
    (out, carry)
}

fn fp_sub_raw(a: [u64; 4], b: [u64; 4]) -> ([u64; 4], bool) {
    let mut out = [0u64; 4];
    let mut borrow = false;
    for i in 0..4 {
        let (d1, b1) = a[i].overflowing_sub(b[i]);
        let (d2, b2) = d1.overflowing_sub(u64::from(borrow));
        out[i] = d2;
        borrow = b1 || b2;
    }
    (out, borrow)
}

fn fp_add(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let (sum, carry) = fp_add_raw(a, b);
    if carry || fp_gte(&sum, &P256_P) {
        fp_sub_raw(sum, P256_P).0
    } else {
        sum
    }
}

fn fp_sub(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let (diff, borrow) = fp_sub_raw(a, b);
    if borrow {
        fp_add_raw(diff, P256_P).0
    } else {
        diff
    }
}

fn fp_mul(a: [u64; 4], b: [u64; 4]) -> [u64; 4] {
    let mut acc = [0u64; 4];
    let mut base = a;
    for limb in b {
        for bit in 0..64 {
            if ((limb >> bit) & 1) == 1 {
                acc = fp_add(acc, base);
            }
            base = fp_add(base, base);
        }
    }
    acc
}

fn is_valid_p256_uncompressed_point(bytes: &[u8; 65]) -> bool {
    if bytes[0] != 0x04 {
        return false;
    }
    let Ok(x_bytes): Result<&[u8; 32], _> = bytes[1..33].try_into() else {
        return false;
    };
    let Ok(y_bytes): Result<&[u8; 32], _> = bytes[33..65].try_into() else {
        return false;
    };
    let (Some(x), Some(y)) = (fp_from_be_bytes(x_bytes), fp_from_be_bytes(y_bytes)) else {
        return false;
    };
    if y == [0u64; 4] {
        return false;
    }
    let y2 = fp_mul(y, y);
    let x2 = fp_mul(x, x);
    let x3 = fp_mul(x2, x);
    let three_x = fp_add(fp_add(x, x), x);
    let rhs = fp_add(fp_sub(x3, three_x), P256_B);
    y2 == rhs
}

// =============================================================================
// Pure-Rust Push Rule, VAPID Subject, and Push Agent URI Validation
// =============================================================================

/// Validates an RFC 8292 VAPID `sub` operator contact URI (`mailto:...` or `https://...`).
pub fn validate_push_vapid_subject(raw: &str) -> Result<String, ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_PUSH_VAPID_SUBJECT_BYTES
        || !trimmed.is_ascii()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'"' || b == b'\\')
    {
        return Err(ClientError::invalid_input(
            "VAPID subject must be a valid mailto: or https:// ASCII contact URI",
        ));
    }
    if let Some(addr) = trimmed.strip_prefix("mailto:") {
        let Some((local, domain)) = addr.split_once('@') else {
            return Err(ClientError::invalid_input(
                "VAPID mailto: subject must contain user@domain",
            ));
        };
        if !local.is_empty() && !domain.is_empty() && !domain.contains('@') && domain.contains('.')
        {
            return Ok(trimmed.to_owned());
        }
        return Err(ClientError::invalid_input(
            "VAPID mailto: subject must contain a valid domain",
        ));
    }
    if let Some(rest) = trimmed.strip_prefix("https://")
        && !rest.is_empty()
        && !rest.starts_with('/')
    {
        return Ok(trimmed.to_owned());
    }
    Err(ClientError::invalid_input(
        "VAPID subject must start with mailto: or https://",
    ))
}

fn is_valid_dns_label(label: &str) -> bool {
    if label.is_empty() || label.len() > MAX_DNS_LABEL_BYTES {
        return false;
    }
    let bytes = label.as_bytes();
    if bytes[0] == b'-' || bytes[bytes.len() - 1] == b'-' {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-')
}

fn parse_whatwg_ipv4_number(raw: &str) -> Option<u32> {
    if raw.is_empty() {
        return None;
    }
    if let Some(hex_part) = raw.strip_prefix("0x").or_else(|| raw.strip_prefix("0X")) {
        return if hex_part.is_empty() {
            Some(0)
        } else {
            u32::from_str_radix(hex_part, 16).ok()
        };
    }
    if raw.len() > 1 && raw.starts_with('0') {
        return u32::from_str_radix(&raw[1..], 8).ok();
    }
    raw.parse::<u32>().ok()
}

fn is_whatwg_ipv4_literal(host: &str) -> bool {
    let mut parts = [0u32; 4];
    let mut count = 0usize;
    for part in host.split('.') {
        if count >= 4 {
            return false;
        }
        let Some(val) = parse_whatwg_ipv4_number(part) else {
            return false;
        };
        parts[count] = val;
        count += 1;
    }
    if count == 0 {
        return false;
    }
    for &p in &parts[..count.saturating_sub(1)] {
        if p > 255 {
            return false;
        }
    }
    let shift = 8u32.saturating_mul(u32::try_from(5usize.saturating_sub(count)).unwrap_or(0));
    let max_last = if shift >= 32 {
        u32::MAX
    } else {
        (1u32 << shift) - 1
    };
    parts[count - 1] <= max_last
}

fn is_ip_like_host(host_lower: &str) -> bool {
    if host_lower.starts_with('[')
        || host_lower.ends_with(']')
        || host_lower.contains(':')
        || IpAddr::from_str(host_lower).is_ok()
        || is_whatwg_ipv4_literal(host_lower)
    {
        return true;
    }
    if let Some(last_label) = host_lower.rsplit('.').next()
        && !last_label.is_empty()
        && last_label.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    false
}

fn normalize_dns_host_pattern(raw: &str) -> Result<String, ClientError> {
    if raw.is_empty() || !raw.is_ascii() {
        return Err(ClientError::invalid_input(
            "push target rule host must be non-empty ASCII",
        ));
    }
    let (wildcard, host_raw) = match raw.strip_prefix("*.") {
        Some(suffix) => (true, suffix),
        None => (false, raw),
    };
    if host_raw.contains('*') {
        return Err(ClientError::invalid_input(
            "push target rule host wildcard is only allowed as leading '*.'",
        ));
    }
    if host_raw.is_empty()
        || host_raw.len() > MAX_DNS_HOST_BYTES
        || host_raw.ends_with('.')
        || host_raw.starts_with('.')
        || host_raw.contains("..")
    {
        return Err(ClientError::invalid_input(
            "push target rule contains invalid DNS hostname",
        ));
    }
    let lower = host_raw.to_ascii_lowercase();
    if is_ip_like_host(&lower) {
        return Err(ClientError::invalid_input(
            "push target rule must use a DNS hostname, not an IP literal",
        ));
    }
    if !lower.split('.').all(is_valid_dns_label) {
        return Err(ClientError::invalid_input(
            "push target rule contains invalid DNS label",
        ));
    }
    if wildcard && lower.split('.').count() < 2 {
        return Err(ClientError::invalid_input(
            "wildcard push target rule suffix must contain at least two DNS labels",
        ));
    }
    if wildcard {
        Ok(format!("*.{lower}"))
    } else {
        Ok(lower)
    }
}

fn normalize_rule_path_str(raw: &str) -> Result<String, ClientError> {
    if raw.is_empty() || raw.len() > MAX_RULE_PATH_PREFIX_BYTES || !raw.is_ascii() {
        return Err(ClientError::invalid_input(
            "push target rule path prefix must be bounded ASCII",
        ));
    }
    if !raw.starts_with('/') {
        return Err(ClientError::invalid_input(
            "push target rule path prefix must start with '/'",
        ));
    }
    if raw
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#' | b'\\'))
        || raw.contains("..")
        || raw.contains("//")
    {
        return Err(ClientError::invalid_input(
            "push target rule path prefix contains disallowed characters or traversal",
        ));
    }
    let (body, trailing_star) = match raw.strip_suffix('*') {
        Some(stem) => (stem, true),
        None => (raw, false),
    };
    if body.contains('*') {
        return Err(ClientError::invalid_input(
            "push target rule path wildcard '*' is only allowed as a single trailing suffix",
        ));
    }
    if trailing_star {
        if body == "/" {
            return Ok("/".to_owned());
        }
        if let Some(dir_prefix) = body.strip_suffix('/') {
            let trimmed = dir_prefix.trim_end_matches('/');
            return if trimmed.is_empty() {
                Ok("/".to_owned())
            } else {
                Ok(trimmed.to_owned())
            };
        }
        return Ok(format!("{body}*"));
    }
    let trimmed = if raw.len() > 1 {
        raw.trim_end_matches('/')
    } else {
        raw
    };
    if trimmed.is_empty() {
        return Ok("/".to_owned());
    }
    Ok(trimmed.to_owned())
}

/// Validates and canonicalizes a `host[:port][/path[*]]` Push Agent allowlist rule string.
pub fn validate_push_agent_rule_str(raw: &str) -> Result<String, ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_PUSH_AGENT_RULE_BYTES
        || !trimmed.is_ascii()
        || trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#' | b'\\' | b'@'))
    {
        return Err(ClientError::invalid_input(format!(
            "invalid push target rule '{trimmed}'"
        )));
    }
    if trimmed.contains("://") {
        return Err(ClientError::invalid_input(
            "push target rule must omit URL scheme (use host[:port][/path])",
        ));
    }
    let (authority, path_opt) = match trimmed.find('/') {
        Some(idx) => (&trimmed[..idx], Some(&trimmed[idx..])),
        None => (trimmed, None),
    };
    if authority.is_empty() {
        return Err(ClientError::invalid_input(
            "push target rule missing hostname",
        ));
    }
    let (host_raw, port_opt) = match authority.split_once(':') {
        None => (authority, None),
        Some((h, port_str)) => {
            if port_str.is_empty()
                || port_str.contains(':')
                || !port_str.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(ClientError::invalid_input(
                    "invalid port in push target rule",
                ));
            }
            let parsed_port = port_str
                .parse::<u16>()
                .map_err(|_| ClientError::invalid_input("invalid port in push target rule"))?;
            if parsed_port == 0 {
                return Err(ClientError::invalid_input(
                    "push target rule port must be non-zero",
                ));
            }
            (h, Some(parsed_port))
        }
    };
    let mut canonical = normalize_dns_host_pattern(host_raw)?;
    if let Some(port) = port_opt
        && port != 443
    {
        canonical.push(':');
        canonical.push_str(&port.to_string());
    }
    if let Some(raw_path) = path_opt {
        canonical.push_str(&normalize_rule_path_str(raw_path)?);
    }
    Ok(canonical)
}

/// Validated metadata extracted from a `push-agent://v1/...` or `push-invite://v1/...` URI.
#[derive(Clone, Eq, PartialEq)]
pub struct ParsedPushAgentUri {
    pub endpoint: EndpointId,
    pub addrs: Vec<String>,
    pub vapid_public_key: [u8; 65],
    pub label: Option<String>,
    pub has_token: bool,
    pub canonical_uri: String,
}

impl fmt::Debug for ParsedPushAgentUri {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedPushAgentUri")
            .field("endpoint", &self.endpoint)
            .field("addrs", &self.addrs)
            .field("label", &self.label)
            .field("has_token", &self.has_token)
            .finish()
    }
}

struct DecodedPublicPushAgentFields {
    endpoint: EndpointId,
    addrs: Vec<String>,
    vapid_public_key: [u8; 65],
    label: Option<String>,
}

fn decode_public_agent_record_cbor(
    decoder: &mut Decoder<'_>,
) -> Result<DecodedPublicPushAgentFields, DecodeError> {
    decoder.array(5)?;
    SchemaVersion::decode(decoder)?;
    let endpoint = EndpointId::decode(decoder)?;
    if endpoint.as_bytes() == &[0u8; 32] {
        return Err(DecodeError::InvalidValue);
    }
    let n_addrs = decoder.bounded_array_len_max(MAX_PUSH_AGENT_ADDRS)?;
    let mut seen_addrs = BTreeSet::new();
    let mut addrs = Vec::with_capacity(n_addrs);
    for _ in 0..n_addrs {
        let addr = decoder.text(MAX_PUSH_AGENT_ADDR_BYTES)?;
        if addr.is_empty()
            || !addr.is_ascii()
            || addr.bytes().any(|b| b <= 0x20 || b == 0x7f)
            || !seen_addrs.insert(addr.clone())
        {
            return Err(DecodeError::InvalidValue);
        }
        addrs.push(addr);
    }
    let vapid_public_key: [u8; 65] = decoder.fixed_bytes()?;
    if !is_valid_p256_uncompressed_point(&vapid_public_key) {
        return Err(DecodeError::InvalidValue);
    }
    let label = decoder.optional_text(MAX_PUSH_AGENT_LABEL_BYTES)?;
    if let Some(ref lbl) = label
        && (lbl.is_empty()
            || lbl.trim() != lbl
            || lbl.trim().is_empty()
            || lbl.chars().any(char::is_control))
    {
        return Err(DecodeError::InvalidValue);
    }
    Ok(DecodedPublicPushAgentFields {
        endpoint,
        addrs,
        vapid_public_key,
        label,
    })
}

/// Strictly validates a `push-agent://v1/...` or `push-invite://v1/...` canonical URI without
/// depending on server/HTTP crates.
pub fn parse_push_agent_uri(raw: &str) -> Result<ParsedPushAgentUri, ClientError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_PUSH_URI_BYTES {
        return Err(ClientError::invalid_input(
            "push agent URI is empty or exceeds maximum length",
        ));
    }
    if let Some(payload) = trimmed.strip_prefix(PUSH_AGENT_URI_PREFIX) {
        if payload.is_empty() {
            return Err(ClientError::invalid_input("empty push-agent URI payload"));
        }
        let raw_bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| ClientError::invalid_input("invalid base64url in push-agent URI"))?;
        let mut dec = Decoder::new(&raw_bytes);
        let decoded = decode_public_agent_record_cbor(&mut dec)
            .map_err(|e| ClientError::invalid_input(format!("invalid push-agent URI: {e:?}")))?;
        dec.finish().map_err(|e| {
            ClientError::invalid_input(format!("trailing bytes in push-agent URI: {e:?}"))
        })?;
        return Ok(ParsedPushAgentUri {
            endpoint: decoded.endpoint,
            addrs: decoded.addrs,
            vapid_public_key: decoded.vapid_public_key,
            label: decoded.label,
            has_token: false,
            canonical_uri: trimmed.to_owned(),
        });
    }
    if let Some(payload) = trimmed.strip_prefix(PUSH_INVITE_URI_PREFIX) {
        if payload.is_empty() {
            return Err(ClientError::invalid_input("empty push-invite URI payload"));
        }
        let raw_bytes = URL_SAFE_NO_PAD
            .decode(payload)
            .map_err(|_| ClientError::invalid_input("invalid base64url in push-invite URI"))?;
        let mut dec = Decoder::new(&raw_bytes);
        dec.array(3)
            .and_then(|()| SchemaVersion::decode(&mut dec))
            .map_err(|e| ClientError::invalid_input(format!("invalid push-invite URI: {e:?}")))?;
        let decoded = decode_public_agent_record_cbor(&mut dec)
            .map_err(|e| ClientError::invalid_input(format!("invalid push-invite URI: {e:?}")))?;
        let token = dec.option::<BlindAccessTokenPair>().map_err(|e| {
            ClientError::invalid_input(format!("invalid token in push-invite URI: {e:?}"))
        })?;
        dec.finish().map_err(|e| {
            ClientError::invalid_input(format!("trailing bytes in push-invite URI: {e:?}"))
        })?;
        return Ok(ParsedPushAgentUri {
            endpoint: decoded.endpoint,
            addrs: decoded.addrs,
            vapid_public_key: decoded.vapid_public_key,
            label: decoded.label,
            has_token: token.is_some(),
            canonical_uri: trimmed.to_owned(),
        });
    }
    Err(ClientError::invalid_input(
        "push agent URI must start with push-invite://v1/ or push-agent://v1/",
    ))
}

// =============================================================================
// Private VersionedJson v1 Wire Schema (never exposed publicly)
// =============================================================================

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PushPreferencesDocWire {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    preview_enabled: bool,
    #[serde(default)]
    custom_agent_uri: Option<String>,
    #[serde(default)]
    muted_domains: Vec<String>,
    #[serde(default)]
    include_personal_on_third_party: bool,
}

// =============================================================================
// Public Domain Document (intentionally NO `Serialize` / `Deserialize`)
// =============================================================================

/// Account-level encrypted push preferences stored inside `Personal` Space at
/// `/.spacekernel/push_preferences.json` (`ManagersOnly`) and mirrored into AEAD-sealed local KV.
///
/// Encoded and decoded strictly through [`Self::encode_v1`] and [`Self::decode_v1`] so the
/// monotonic storage version gate can never be bypassed by direct serde deserialization.
#[derive(Clone, Default, Eq, PartialEq)]
pub struct PushPreferencesDoc {
    enabled: bool,
    preview_enabled: bool,
    custom_agent_uri: Option<String>,
    muted_domains: BTreeSet<AccessDomainId>,
    include_personal_on_third_party: bool,
}

impl fmt::Debug for PushPreferencesDoc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PushPreferencesDoc")
            .field("enabled", &self.enabled)
            .field("preview_enabled", &self.preview_enabled)
            .field("has_custom_agent_uri", &self.custom_agent_uri.is_some())
            .field("muted_domains_len", &self.muted_domains.len())
            .field(
                "include_personal_on_third_party",
                &self.include_personal_on_third_party,
            )
            .finish()
    }
}

impl PushPreferencesDoc {
    pub const fn enabled(&self) -> bool {
        self.enabled
    }

    pub const fn preview_enabled(&self) -> bool {
        self.preview_enabled
    }

    pub fn custom_agent_uri(&self) -> Option<&str> {
        self.custom_agent_uri.as_deref()
    }

    pub const fn muted_domains(&self) -> &BTreeSet<AccessDomainId> {
        &self.muted_domains
    }

    pub const fn include_personal_on_third_party(&self) -> bool {
        self.include_personal_on_third_party
    }

    pub fn is_default(&self) -> bool {
        !self.enabled
            && !self.preview_enabled
            && self.custom_agent_uri.is_none()
            && self.muted_domains.is_empty()
            && !self.include_personal_on_third_party
    }

    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
    }

    pub fn set_preview_enabled(&mut self, preview_enabled: bool) {
        self.preview_enabled = preview_enabled;
    }

    pub fn set_include_personal_on_third_party(&mut self, include: bool) {
        self.include_personal_on_third_party = include;
    }

    pub fn set_custom_agent_uri(&mut self, uri: String) -> Result<ParsedPushAgentUri, ClientError> {
        let parsed = parse_push_agent_uri(&uri)?;
        self.custom_agent_uri = Some(parsed.canonical_uri.clone());
        Ok(parsed)
    }

    pub fn clear_custom_agent_uri(&mut self) -> bool {
        self.custom_agent_uri.take().is_some()
    }

    pub fn set_muted_domain(
        &mut self,
        domain: AccessDomainId,
        muted: bool,
    ) -> Result<bool, ClientError> {
        if muted {
            if !self.muted_domains.contains(&domain)
                && self.muted_domains.len() >= MAX_MUTED_DOMAINS
            {
                return Err(ClientError::invalid_input(format!(
                    "maximum of {MAX_MUTED_DOMAINS} muted domains reached"
                )));
            }
            Ok(self.muted_domains.insert(domain))
        } else {
            Ok(self.muted_domains.remove(&domain))
        }
    }

    pub fn to_runtime_config(&self) -> PushClientRuntimeConfig {
        PushClientRuntimeConfig {
            enabled: self.enabled,
            preview_enabled: self.preview_enabled,
            custom_agent_uri: self.custom_agent_uri.clone(),
            muted_domains: self.muted_domains.clone(),
            include_personal_on_third_party: self.include_personal_on_third_party,
        }
    }

    /// Returns a strictly sanitized UI summary that NEVER exposes secret invite tokens.
    pub fn summary(&self) -> PushPreferencesSummary {
        let parsed = self
            .custom_agent_uri
            .as_deref()
            .and_then(|uri| parse_push_agent_uri(uri).ok());
        PushPreferencesSummary {
            enabled: self.enabled,
            preview_enabled: self.preview_enabled,
            custom_agent_endpoint_hex: parsed.as_ref().map(|p| hex::encode(p.endpoint.as_bytes())),
            custom_agent_label: parsed.as_ref().and_then(|p| p.label.clone()),
            custom_agent_has_token: parsed.as_ref().is_some_and(|p| p.has_token),
            muted_domain_ids: self
                .muted_domains
                .iter()
                .map(|d| hex::encode(d.as_bytes()))
                .collect(),
            include_personal_on_third_party: self.include_personal_on_third_party,
        }
    }

    pub fn encode_v1(&self) -> Result<Vec<u8>, ClientError> {
        let wire = PushPreferencesDocWire {
            enabled: self.enabled,
            preview_enabled: self.preview_enabled,
            custom_agent_uri: self.custom_agent_uri.clone(),
            muted_domains: self
                .muted_domains
                .iter()
                .map(|d| hex::encode(d.as_bytes()))
                .collect(),
            include_personal_on_third_party: self.include_personal_on_third_party,
        };
        VersionedJson::encode_v1(&wire)
            .map_err(|e| ClientError::internal(format!("encode push preferences: {e}")))
    }

    pub fn decode_v1(bytes: &[u8]) -> Result<Self, ClientError> {
        let wire: PushPreferencesDocWire =
            match VersionedJson::decode_v1(bytes, "decode push preferences") {
                Ok(doc) => doc,
                Err(e @ FsError::VersionTooNew { .. }) => {
                    return Err(ClientError::new(
                        ClientErrorCode::StorageVersionTooNew,
                        e.to_string(),
                    ));
                }
                Err(other) => {
                    return Err(ClientError::new(
                        ClientErrorCode::StorageCorrupt,
                        other.to_string(),
                    ));
                }
            };
        if let Ok(serde_json::Value::Object(map)) =
            serde_json::from_slice::<serde_json::Value>(bytes)
        {
            for key in map.keys() {
                if !matches!(
                    key.as_str(),
                    "schema_version"
                        | "schemaVersion"
                        | "enabled"
                        | "previewEnabled"
                        | "customAgentUri"
                        | "mutedDomains"
                        | "includePersonalOnThirdParty"
                ) {
                    return Err(ClientError::new(
                        ClientErrorCode::StorageCorrupt,
                        format!("unexpected field '{key}' in push preferences v1 document"),
                    ));
                }
            }
        }
        if wire.muted_domains.len() > MAX_MUTED_DOMAINS {
            return Err(ClientError::new(
                ClientErrorCode::StorageCorrupt,
                format!("muted domains list exceeds maximum of {MAX_MUTED_DOMAINS}"),
            ));
        }
        let custom_agent_uri = match wire.custom_agent_uri {
            Some(raw) => {
                let parsed = parse_push_agent_uri(&raw).map_err(|err| {
                    ClientError::new(
                        ClientErrorCode::StorageCorrupt,
                        format!(
                            "invalid custom push agent URI in persisted store: {}",
                            err.message
                        ),
                    )
                })?;
                Some(parsed.canonical_uri)
            }
            None => None,
        };
        let mut muted_domains = BTreeSet::new();
        for hex_str in wire.muted_domains {
            let domain = AccessDomainId::from_hex(&hex_str).map_err(|_| {
                ClientError::new(
                    ClientErrorCode::StorageCorrupt,
                    "invalid muted domain ID in push preferences store",
                )
            })?;
            muted_domains.insert(domain);
        }
        Ok(Self {
            enabled: wire.enabled,
            preview_enabled: wire.preview_enabled,
            custom_agent_uri,
            muted_domains,
            include_personal_on_third_party: wire.include_personal_on_third_party,
        })
    }
}

// =============================================================================
// Per-Store Serialization & Persistence Helpers
// =============================================================================

fn push_prefs_lock_for(fabric: &dyn FabricDataPlane) -> Arc<Mutex<()>> {
    type LockMap = BTreeMap<[u8; 32], Weak<Mutex<()>>>;
    static LOCKS: OnceLock<StdMutex<LockMap>> = OnceLock::new();
    let table = LOCKS.get_or_init(|| StdMutex::new(BTreeMap::new()));
    let key = fabric.store_id();
    let mut guard = table
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.retain(|_, weak| weak.strong_count() > 0);
    if let Some(existing) = guard.get(&key).and_then(Weak::upgrade) {
        return existing;
    }
    let created = Arc::new(Mutex::new(()));
    guard.insert(key, Arc::downgrade(&created));
    created
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum PushPrefsStorageFault {
    VersionTooNew(String),
    Corrupt(String),
}

impl PushPrefsStorageFault {
    fn from_error(err: &ClientError) -> Option<Self> {
        match err.code {
            ClientErrorCode::StorageVersionTooNew => Some(Self::VersionTooNew(err.message.clone())),
            ClientErrorCode::StorageCorrupt => Some(Self::Corrupt(err.message.clone())),
            _ => None,
        }
    }

    fn format_status_error(&self) -> String {
        match self {
            Self::VersionTooNew(msg) => format!("StorageVersionTooNew: {msg}"),
            Self::Corrupt(msg) => format!("StorageCorrupt: {msg}"),
        }
    }
}

fn push_prefs_faults_map() -> &'static StdMutex<BTreeMap<[u8; 32], PushPrefsStorageFault>> {
    static FAULTS: OnceLock<StdMutex<BTreeMap<[u8; 32], PushPrefsStorageFault>>> = OnceLock::new();
    FAULTS.get_or_init(|| StdMutex::new(BTreeMap::new()))
}

fn record_push_prefs_fault(fabric: &dyn FabricDataPlane, fault: PushPrefsStorageFault) {
    let mut guard = push_prefs_faults_map()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.insert(fabric.store_id(), fault);
}

fn clear_push_prefs_fault(fabric: &dyn FabricDataPlane) {
    let mut guard = push_prefs_faults_map()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.remove(&fabric.store_id());
}

fn current_push_prefs_fault(fabric: &dyn FabricDataPlane) -> Option<PushPrefsStorageFault> {
    let guard = push_prefs_faults_map()
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    guard.get(&fabric.store_id()).cloned()
}

enum PersonalSpacePushRead {
    NotReady,
    Missing,
    PendingSync,
    Present(PushPreferencesDoc),
}

async fn read_local_cache(
    fabric: &dyn FabricDataPlane,
) -> Result<Option<(PushPreferencesDoc, Vec<u8>)>, ClientError> {
    let raw = fabric
        .local_kv_get(PUSH_PREFERENCES_LOCAL_KV_KEY)
        .await
        .map_err(|e| ClientError::from_fabric("load push preferences cache", &e))?;
    let Some(bytes) = raw else {
        return Ok(None);
    };
    let doc = PushPreferencesDoc::decode_v1(&bytes)?;
    Ok(Some((doc, bytes)))
}

async fn write_local_cache_bytes(
    fabric: &dyn FabricDataPlane,
    bytes: &[u8],
) -> Result<(), ClientError> {
    fabric
        .local_kv_put(PUSH_PREFERENCES_LOCAL_KV_KEY, bytes)
        .await
        .map_err(|e| ClientError::from_fabric("store push preferences cache", &e))
}

async fn is_doc_pending_genesis_sync(backend: &SpaceFsBackend) -> bool {
    if let Ok(root_q) = backend.list_quarantined_entries(&FsPath::root()).await
        && root_q.iter().any(|entry| {
            entry.name.eq_ignore_ascii_case(KERNEL_RESERVED_ROOT_DIR)
                && entry.reason == QuarantineReason::MissingGenesis
        })
    {
        return true;
    }
    if let Ok(dir_path) = FsPath::parse(PUSH_PREFERENCES_SPACE_DIR)
        && let Ok(dir_q) = backend.list_quarantined_entries(&dir_path).await
        && dir_q.iter().any(|entry| {
            entry.name == "push_preferences.json"
                && entry.reason == QuarantineReason::MissingGenesis
        })
    {
        return true;
    }
    false
}

async fn read_personal_space_doc(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<PersonalSpacePushRead, ClientError> {
    let data_plane: Arc<dyn FabricDataPlane> = Arc::clone(fabric) as Arc<dyn FabricDataPlane>;
    let Some(personal) = ready_personal_space(&data_plane)
        .await
        .map_err(|e| ClientError::from_fs("locate personal space for push preferences", &e))?
    else {
        return Ok(PersonalSpacePushRead::NotReady);
    };
    let backend = SpaceFsBackend::for_space_kernel_reserved(data_plane, personal);
    let path = FsPath::parse(PUSH_PREFERENCES_SPACE_PATH)
        .map_err(|e| ClientError::from_fs("parse push preferences path", &e))?;
    match backend.read(&path).await {
        Ok(bytes) => Ok(PersonalSpacePushRead::Present(
            PushPreferencesDoc::decode_v1(&bytes)?,
        )),
        Err(FsError::NotFound) => {
            if is_doc_pending_genesis_sync(&backend).await {
                Ok(PersonalSpacePushRead::PendingSync)
            } else {
                Ok(PersonalSpacePushRead::Missing)
            }
        }
        Err(FsError::MissingObject) => Ok(PersonalSpacePushRead::PendingSync),
        Err(e @ FsError::VersionTooNew { .. }) => Err(ClientError::new(
            ClientErrorCode::StorageVersionTooNew,
            e.to_string(),
        )),
        Err(other) => Err(ClientError::from_fs(
            "read push preferences from personal space",
            &other,
        )),
    }
}

async fn write_personal_space_doc_if_ready(
    fabric: &Arc<dyn FabricFacade>,
    bytes: &[u8],
) -> Result<bool, ClientError> {
    let data_plane: Arc<dyn FabricDataPlane> = Arc::clone(fabric) as Arc<dyn FabricDataPlane>;
    let Some(personal) = ready_personal_space(&data_plane)
        .await
        .map_err(|e| ClientError::from_fs("locate personal space for push preferences", &e))?
    else {
        return Ok(false);
    };
    let backend = SpaceFsBackend::for_space_kernel_reserved(data_plane, personal);
    let dir_path = FsPath::parse(PUSH_PREFERENCES_SPACE_DIR)
        .map_err(|e| ClientError::from_fs("parse push preferences dir", &e))?;
    let file_path = FsPath::parse(PUSH_PREFERENCES_SPACE_PATH)
        .map_err(|e| ClientError::from_fs("parse push preferences path", &e))?;
    ensure_managers_only_dir(&backend, &dir_path)
        .await
        .map_err(|e| ClientError::from_fs("create push preferences directory", &e))?;
    let _ = backend
        .write_with_policy(&file_path, bytes, FsWritePolicy::ManagersOnly)
        .await
        .map_err(|e| ClientError::from_fs("write push preferences to personal space", &e))?;
    Ok(true)
}

async fn load_authoritative_doc_for_read_locked(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<(PushPreferencesDoc, Option<Vec<u8>>, bool), ClientError> {
    match read_personal_space_doc(fabric).await? {
        PersonalSpacePushRead::Present(space_doc) => {
            let cached_bytes = match read_local_cache(fabric.as_ref()).await {
                Ok(Some((_, bytes))) => Some(bytes),
                Ok(None) => None,
                Err(err) if err.code == ClientErrorCode::StorageCorrupt => None,
                Err(err) => return Err(err),
            };
            Ok((space_doc, cached_bytes, true))
        }
        PersonalSpacePushRead::NotReady
        | PersonalSpacePushRead::Missing
        | PersonalSpacePushRead::PendingSync => match read_local_cache(fabric.as_ref()).await? {
            Some((doc, bytes)) => Ok((doc, Some(bytes), false)),
            None => Ok((PushPreferencesDoc::default(), None, false)),
        },
    }
}

async fn load_authoritative_doc_for_mutation_locked(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<PushPreferencesDoc, ClientError> {
    match read_personal_space_doc(fabric).await? {
        PersonalSpacePushRead::Present(space_doc) => {
            if let Err(err) = read_local_cache(fabric.as_ref()).await
                && err.code == ClientErrorCode::StorageVersionTooNew
            {
                return Err(err);
            }
            Ok(space_doc)
        }
        PersonalSpacePushRead::PendingSync => Err(ClientError::from_fs(
            "push preferences pending sync",
            &FsError::MissingObject,
        )),
        PersonalSpacePushRead::NotReady | PersonalSpacePushRead::Missing => {
            Ok(read_local_cache(fabric.as_ref())
                .await?
                .map(|(doc, _)| doc)
                .unwrap_or_default())
        }
    }
}

// =============================================================================
// Lifecycle & Cross-Device Reconciliation
// =============================================================================

/// Hydrates account-level push preferences from the sealed local KV cache first, reconciles
/// against `Personal` Space (`/.spacekernel/push_preferences.json`), applies them to
/// `push_runtime`, and signals `on_node_unlocked()`.
///
/// Corrupt or too-new `push_preferences.json` / cache files NEVER fail `open_node` or
/// `unlock_node`: push client stays fail-closed disabled and the fault is surfaced via
/// `push_get_client_status`.
pub(crate) async fn hydrate_push_preferences_on_ready(
    fabric: &Arc<dyn FabricFacade>,
    push_runtime: Option<&Arc<dyn PushRuntimePort>>,
) -> Result<(), ClientError> {
    if fabric.local_user().await.is_err() {
        return Ok(());
    }
    let lock = push_prefs_lock_for(fabric.as_ref());
    let _guard = lock.lock().await;

    let cached_res = read_local_cache(fabric.as_ref()).await;
    let space_res = read_personal_space_doc(fabric).await;

    let mut applied_fail_closed = false;
    match space_res {
        Ok(PersonalSpacePushRead::Present(space_doc)) => {
            // If the local cache carries a newer schema version than this binary, stay fail-closed
            // rather than overwriting it. A corrupt local cache is healed from valid Personal Space.
            if let Err(ref err) = cached_res
                && err.code == ClientErrorCode::StorageVersionTooNew
            {
                if let Some(fault) = PushPrefsStorageFault::from_error(err) {
                    record_push_prefs_fault(fabric.as_ref(), fault);
                }
                applied_fail_closed = true;
            } else {
                clear_push_prefs_fault(fabric.as_ref());
                let space_bytes = space_doc.encode_v1()?;
                let cached_bytes = cached_res
                    .as_ref()
                    .ok()
                    .and_then(|opt| opt.as_ref().map(|(_, b)| b.as_slice()));
                if cached_bytes != Some(space_bytes.as_slice()) {
                    write_local_cache_bytes(fabric.as_ref(), &space_bytes).await?;
                }
                if let Some(rt) = push_runtime {
                    rt.apply_client_preferences(space_doc.to_runtime_config())
                        .await?;
                }
            }
        }
        Ok(
            PersonalSpacePushRead::NotReady
            | PersonalSpacePushRead::Missing
            | PersonalSpacePushRead::PendingSync,
        ) => match cached_res {
            Ok(Some((cached_doc, _))) => {
                clear_push_prefs_fault(fabric.as_ref());
                if let Some(rt) = push_runtime {
                    rt.apply_client_preferences(cached_doc.to_runtime_config())
                        .await?;
                }
            }
            Ok(None) => {
                clear_push_prefs_fault(fabric.as_ref());
                if let Some(rt) = push_runtime {
                    rt.apply_client_preferences(PushPreferencesDoc::default().to_runtime_config())
                        .await?;
                }
            }
            Err(err) => {
                if let Some(fault) = PushPrefsStorageFault::from_error(&err) {
                    record_push_prefs_fault(fabric.as_ref(), fault);
                    applied_fail_closed = true;
                } else {
                    return Err(err);
                }
            }
        },
        Err(err) => {
            if let Some(fault) = PushPrefsStorageFault::from_error(&err) {
                record_push_prefs_fault(fabric.as_ref(), fault);
                applied_fail_closed = true;
            } else {
                return Err(err);
            }
        }
    }

    if applied_fail_closed && let Some(rt) = push_runtime {
        rt.apply_client_preferences(PushPreferencesDoc::default().to_runtime_config())
            .await?;
    }
    drop(_guard);

    if let Some(rt) = push_runtime {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort push runtime unlock hook so offline nodes still open cleanly"
        )]
        let _ = rt.on_node_unlocked().await;
    }
    Ok(())
}

/// Reloads `/.spacekernel/push_preferences.json` from `Personal` Space after incoming
/// `RecordAccepted` or `DomainControlUpdated` events on the personal domain, updating the sealed
/// local bootstrap cache and applying changes to `push_runtime`.
pub(crate) async fn sync_push_preferences_from_personal_space(
    fabric: &Arc<dyn FabricFacade>,
    push_runtime: Option<&Arc<dyn PushRuntimePort>>,
) -> Result<bool, ClientError> {
    if fabric.local_user().await.is_err() {
        return Ok(false);
    }
    let lock = push_prefs_lock_for(fabric.as_ref());
    let _guard = lock.lock().await;

    let space_doc = match read_personal_space_doc(fabric).await {
        Ok(PersonalSpacePushRead::Present(doc)) => doc,
        Ok(
            PersonalSpacePushRead::NotReady
            | PersonalSpacePushRead::Missing
            | PersonalSpacePushRead::PendingSync,
        ) => return Ok(false),
        Err(err) => {
            if let Some(fault) = PushPrefsStorageFault::from_error(&err) {
                let prev_fault = current_push_prefs_fault(fabric.as_ref());
                record_push_prefs_fault(fabric.as_ref(), fault.clone());
                if let Some(rt) = push_runtime {
                    rt.apply_client_preferences(PushPreferencesDoc::default().to_runtime_config())
                        .await?;
                }
                return Ok(prev_fault.as_ref() != Some(&fault));
            }
            return Err(err);
        }
    };

    let cached = match read_local_cache(fabric.as_ref()).await {
        Ok(c) => c,
        Err(err) if err.code == ClientErrorCode::StorageCorrupt => None,
        Err(err) => {
            if let Some(fault) = PushPrefsStorageFault::from_error(&err) {
                record_push_prefs_fault(fabric.as_ref(), fault);
                if let Some(rt) = push_runtime {
                    rt.apply_client_preferences(PushPreferencesDoc::default().to_runtime_config())
                        .await?;
                }
                return Ok(true);
            }
            return Err(err);
        }
    };
    let had_fault = current_push_prefs_fault(fabric.as_ref()).is_some();
    clear_push_prefs_fault(fabric.as_ref());

    let space_bytes = space_doc.encode_v1()?;
    let cache_differs = cached.as_ref().map(|(_, b)| b.as_slice()) != Some(space_bytes.as_slice());
    let doc_differs = had_fault || cached.as_ref().map(|(d, _)| d) != Some(&space_doc);

    if cache_differs {
        write_local_cache_bytes(fabric.as_ref(), &space_bytes).await?;
    }
    if doc_differs && let Some(rt) = push_runtime {
        rt.apply_client_preferences(space_doc.to_runtime_config())
            .await?;
    }
    Ok(cache_differs || doc_differs)
}

/// Flushes pre-existing local push preferences into a freshly committed `Personal` Space if
/// `/.spacekernel/push_preferences.json` does not already exist.
pub(crate) async fn flush_local_push_preferences_to_personal_space_if_missing(
    fabric: &Arc<dyn FabricFacade>,
) -> Result<(), ClientError> {
    if fabric.local_user().await.is_err() {
        return Ok(());
    }
    let lock = push_prefs_lock_for(fabric.as_ref());
    let _guard = lock.lock().await;

    match read_personal_space_doc(fabric).await {
        Ok(PersonalSpacePushRead::Missing) => {}
        Ok(_) => return Ok(()),
        Err(err) => {
            if let Some(fault) = PushPrefsStorageFault::from_error(&err) {
                record_push_prefs_fault(fabric.as_ref(), fault);
                return Ok(());
            }
            return Err(err);
        }
    }
    match read_local_cache(fabric.as_ref()).await {
        Ok(Some((doc, bytes))) if !doc.is_default() => {
            let _ = write_personal_space_doc_if_ready(fabric, &bytes).await?;
        }
        Ok(_) => {}
        Err(err) => {
            if let Some(fault) = PushPrefsStorageFault::from_error(&err) {
                record_push_prefs_fault(fabric.as_ref(), fault);
                return Ok(());
            }
            return Err(err);
        }
    }
    Ok(())
}

// =============================================================================
// Status Assembly Helpers
// =============================================================================

fn merge_doc_into_client_status(
    mut status: PushClientStatusInfo,
    doc: &PushPreferencesDoc,
) -> PushClientStatusInfo {
    let summary = doc.summary();
    status.enabled = summary.enabled;
    status.preview_enabled = summary.preview_enabled;
    status.include_personal_on_third_party = summary.include_personal_on_third_party;
    status.muted_domain_ids = summary.muted_domain_ids;
    if summary.custom_agent_endpoint_hex.is_some() {
        status.is_custom_agent = true;
        status.custom_agent_has_token = summary.custom_agent_has_token;
        if status.active_agent_endpoint_hex.is_none() {
            status.active_agent_endpoint_hex = summary.custom_agent_endpoint_hex;
        }
        if status.active_agent_label.is_none() {
            status.active_agent_label = summary.custom_agent_label;
        }
    } else {
        status.is_custom_agent = false;
        status.custom_agent_has_token = false;
    }
    status
}

async fn build_client_status_for_node(
    fabric: &Arc<dyn FabricFacade>,
    push_runtime: Option<&Arc<dyn PushRuntimePort>>,
    doc: &PushPreferencesDoc,
    fault: Option<&PushPrefsStorageFault>,
) -> Result<PushClientStatusInfo, ClientError> {
    let base = match push_runtime {
        Some(rt) => rt.client_status().await?,
        None => {
            let summary = doc.summary();
            let parsed_custom = doc
                .custom_agent_uri()
                .and_then(|uri| parse_push_agent_uri(uri).ok());
            PushClientStatusInfo {
                enabled: summary.enabled,
                preview_enabled: summary.preview_enabled,
                active_agent_endpoint_hex: summary.custom_agent_endpoint_hex,
                active_agent_label: summary.custom_agent_label,
                active_agent_vapid_public_key_hex: parsed_custom
                    .as_ref()
                    .map(|p| hex::encode(p.vapid_public_key)),
                is_custom_agent: parsed_custom.is_some(),
                custom_agent_has_token: summary.custom_agent_has_token,
                has_device_subscription: false,
                registration_state: if summary.enabled {
                    PushRegistrationStateKind::Unconfigured
                } else {
                    PushRegistrationStateKind::Idle
                },
                accepted_mailbox_count: 0,
                truncated_count: 0,
                lease_expires_at_wall_ms: None,
                last_error: None,
                directory_agents_count: 0,
                directory_agents: Vec::new(),
                muted_domain_ids: summary.muted_domain_ids,
                include_personal_on_third_party: summary.include_personal_on_third_party,
            }
        }
    };
    let _ = fabric;
    let mut merged = merge_doc_into_client_status(base, doc);
    if let Some(storage_fault) = fault {
        merged.enabled = false;
        merged.preview_enabled = false;
        merged.registration_state = PushRegistrationStateKind::Error;
        merged.last_error = Some(storage_fault.format_status_error());
    }
    Ok(merged)
}

/// Persists `doc` to `Personal` Space + sealed local KV cache and updates `PushRuntimePort`
/// in-memory config while holding `push_prefs_lock_for`. Callers MUST drop the lock guard BEFORE
/// running any network RPC (`trigger_client_sync`).
async fn persist_and_apply_doc_locked(
    node_id: u64,
    fabric: &Arc<dyn FabricFacade>,
    push_runtime: Option<&Arc<dyn PushRuntimePort>>,
    doc: &PushPreferencesDoc,
) -> Result<(), ClientError> {
    let encoded = doc.encode_v1()?;
    let _ = write_personal_space_doc_if_ready(fabric, &encoded).await?;
    write_local_cache_bytes(fabric.as_ref(), &encoded).await?;
    clear_push_prefs_fault(fabric.as_ref());

    if let Some(rt) = push_runtime {
        rt.apply_client_preferences(doc.to_runtime_config()).await?;
    }
    if let Ok((_, pm)) = get_node_fs(node_id) {
        pm.notify_sys_topic(SysWatchTopic::Node);
    }
    Ok(())
}

// =============================================================================
// Trusted Host Admin Operations
// =============================================================================

pub async fn push_agent_public_status(
    node_id: u64,
) -> Result<PushAgentPublicStatusInfo, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        if let Some(rt) = get_node_push_runtime(node_id)? {
            return rt.agent_public_status().await;
        }
        let status = fabric
            .status()
            .await
            .map_err(|e| ClientError::from_fabric("push agent node status", &e))?;
        Ok(PushAgentPublicStatusInfo {
            mode: PushAgentModeKind::Off,
            endpoint_hex: hex::encode(status.endpoint.as_bytes()),
            addrs: status.addrs,
            vapid_public_key_hex: None,
            public_uri: None,
            allowed_rules: Vec::new(),
            max_mailboxes_per_client: 0,
            allow_preview_forwarding: false,
            allow_private_lan_targets: false,
            active_registrations: 0,
            active_watched_mailboxes: 0,
            delivered_count: 0,
            vapid_auth_rejected_count: 0,
            platform_supported: platform_can_assist_offline_sync(),
        })
    })
    .await
}

pub async fn push_issue_invite_uri(
    node_id: u64,
    label: String,
) -> Result<IssuedPushInviteInfo, ClientError> {
    let valid_label = validate_blind_token_label(&label)?;
    run_on_runtime(async move {
        let Some(rt) = get_node_push_runtime(node_id)? else {
            return Err(ClientError::new(
                ClientErrorCode::Unsupported,
                "push agent runtime is unavailable on this platform",
            ));
        };
        let issued = rt.issue_private_invite_uri(valid_label).await?;
        if let Ok((_, pm)) = get_node_fs(node_id) {
            pm.notify_sys_topic(SysWatchTopic::Node);
        }
        Ok(issued)
    })
    .await
}

pub async fn push_get_client_status(node_id: u64) -> Result<PushClientStatusInfo, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let push_runtime = get_node_push_runtime(node_id)?;
        if fabric.local_user().await.is_err() {
            return build_client_status_for_node(
                &fabric,
                push_runtime.as_ref(),
                &PushPreferencesDoc::default(),
                None,
            )
            .await;
        }
        let (doc, fault) = {
            let lock = push_prefs_lock_for(fabric.as_ref());
            let _guard = lock.lock().await;
            match load_authoritative_doc_for_read_locked(&fabric).await {
                Ok((doc, cached_bytes, from_space)) => {
                    clear_push_prefs_fault(fabric.as_ref());
                    if from_space {
                        let encoded = doc.encode_v1()?;
                        if cached_bytes.as_deref() != Some(encoded.as_slice()) {
                            write_local_cache_bytes(fabric.as_ref(), &encoded).await?;
                            if let Some(ref rt) = push_runtime {
                                rt.apply_client_preferences(doc.to_runtime_config()).await?;
                            }
                        }
                    }
                    (doc, None)
                }
                Err(err) => {
                    if let Some(storage_fault) = PushPrefsStorageFault::from_error(&err) {
                        record_push_prefs_fault(fabric.as_ref(), storage_fault.clone());
                        if let Some(ref rt) = push_runtime {
                            rt.apply_client_preferences(
                                PushPreferencesDoc::default().to_runtime_config(),
                            )
                            .await?;
                        }
                        (PushPreferencesDoc::default(), Some(storage_fault))
                    } else {
                        return Err(err);
                    }
                }
            }
        };
        build_client_status_for_node(&fabric, push_runtime.as_ref(), &doc, fault.as_ref()).await
    })
    .await
}

pub async fn push_set_custom_agent(
    node_id: u64,
    agent_uri: String,
) -> Result<PushClientStatusInfo, ClientError> {
    let parsed = parse_push_agent_uri(&agent_uri)?;
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let push_runtime = get_node_push_runtime(node_id)?;
        let _ = fabric
            .local_user()
            .await
            .map_err(|e| ClientError::from_fabric("set custom push agent", &e))?;
        let doc = {
            let lock = push_prefs_lock_for(fabric.as_ref());
            let _guard = lock.lock().await;
            let mut doc = load_authoritative_doc_for_mutation_locked(&fabric).await?;
            let _ = doc.set_custom_agent_uri(parsed.canonical_uri)?;
            persist_and_apply_doc_locked(node_id, &fabric, push_runtime.as_ref(), &doc).await?;
            doc
        };
        if let Some(ref rt) = push_runtime {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort push registration resync / previous-agent unregister outside prefs lock"
            )]
            let _ = rt.trigger_client_sync().await;
        }
        build_client_status_for_node(&fabric, push_runtime.as_ref(), &doc, None).await
    })
    .await
}

pub async fn push_clear_custom_agent(node_id: u64) -> Result<PushClientStatusInfo, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let push_runtime = get_node_push_runtime(node_id)?;
        let _ = fabric
            .local_user()
            .await
            .map_err(|e| ClientError::from_fabric("clear custom push agent", &e))?;
        let (doc, changed) = {
            let lock = push_prefs_lock_for(fabric.as_ref());
            let _guard = lock.lock().await;
            match load_authoritative_doc_for_mutation_locked(&fabric).await {
                Ok(mut doc) => {
                    let changed = doc.clear_custom_agent_uri();
                    if changed {
                        persist_and_apply_doc_locked(node_id, &fabric, push_runtime.as_ref(), &doc)
                            .await?;
                    }
                    (doc, changed)
                }
                Err(err) if err.code == ClientErrorCode::StorageCorrupt => {
                    // Explicit recovery path for corrupt push preferences: reset cleanly to a fresh
                    // v1 default doc. `StorageVersionTooNew` still fails closed above!
                    let reset_doc = PushPreferencesDoc::default();
                    persist_and_apply_doc_locked(
                        node_id,
                        &fabric,
                        push_runtime.as_ref(),
                        &reset_doc,
                    )
                    .await?;
                    (reset_doc, true)
                }
                Err(err) => return Err(err),
            }
        };
        if changed && let Some(ref rt) = push_runtime {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort push registration resync / previous-agent unregister outside prefs lock"
            )]
            let _ = rt.trigger_client_sync().await;
        }
        build_client_status_for_node(&fabric, push_runtime.as_ref(), &doc, None).await
    })
    .await
}

pub async fn push_set_muted_domain(
    node_id: u64,
    domain_id_hex: String,
    muted: bool,
) -> Result<PushClientStatusInfo, ClientError> {
    let domain = parse_id_hex(&domain_id_hex, "domainId", AccessDomainId::from_hex)?;
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let push_runtime = get_node_push_runtime(node_id)?;
        let _ = fabric
            .local_user()
            .await
            .map_err(|e| ClientError::from_fabric("set muted push domain", &e))?;
        let (doc, changed) = {
            let lock = push_prefs_lock_for(fabric.as_ref());
            let _guard = lock.lock().await;
            let mut doc = load_authoritative_doc_for_mutation_locked(&fabric).await?;
            let changed = doc.set_muted_domain(domain, muted)?;
            if changed {
                persist_and_apply_doc_locked(node_id, &fabric, push_runtime.as_ref(), &doc).await?;
            }
            (doc, changed)
        };
        if changed && let Some(ref rt) = push_runtime {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort push registration resync outside prefs lock"
            )]
            let _ = rt.trigger_client_sync().await;
        }
        build_client_status_for_node(&fabric, push_runtime.as_ref(), &doc, None).await
    })
    .await
}

pub async fn push_set_preferences(
    node_id: u64,
    enabled: Option<bool>,
    preview_enabled: Option<bool>,
    include_personal_on_third_party: Option<bool>,
) -> Result<PushClientStatusInfo, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let push_runtime = get_node_push_runtime(node_id)?;
        let _ = fabric
            .local_user()
            .await
            .map_err(|e| ClientError::from_fabric("set push preferences", &e))?;
        let (doc, changed) = {
            let lock = push_prefs_lock_for(fabric.as_ref());
            let _guard = lock.lock().await;
            let (mut doc, recovered_from_corrupt) =
                match load_authoritative_doc_for_mutation_locked(&fabric).await {
                    Ok(doc) => (doc, false),
                    Err(err) if err.code == ClientErrorCode::StorageCorrupt => {
                        (PushPreferencesDoc::default(), true)
                    }
                    Err(err) => return Err(err),
                };
            let prev = doc.clone();
            if let Some(v) = enabled {
                doc.set_enabled(v);
            }
            if let Some(v) = preview_enabled {
                doc.set_preview_enabled(v);
            }
            if let Some(v) = include_personal_on_third_party {
                doc.set_include_personal_on_third_party(v);
            }
            let changed = recovered_from_corrupt || doc != prev;
            if changed {
                persist_and_apply_doc_locked(node_id, &fabric, push_runtime.as_ref(), &doc).await?;
            }
            (doc, changed)
        };
        if changed && let Some(ref rt) = push_runtime {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort push registration resync / disable unregister outside prefs lock"
            )]
            let _ = rt.trigger_client_sync().await;
        }
        build_client_status_for_node(&fabric, push_runtime.as_ref(), &doc, None).await
    })
    .await
}

pub async fn push_update_device_subscription(
    node_id: u64,
    target: Option<PushDeviceTargetInput>,
) -> Result<PushClientStatusInfo, ClientError> {
    if let Some(ref t) = target
        && (t.endpoint.trim().is_empty() || t.p256dh.trim().is_empty() || t.auth.trim().is_empty())
    {
        return Err(ClientError::invalid_input(
            "push device subscription endpoint, p256dh, and auth must be non-empty",
        ));
    }
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let Some(rt) = get_node_push_runtime(node_id)? else {
            return Err(ClientError::new(
                ClientErrorCode::Unsupported,
                "push client runtime is unavailable on this platform",
            ));
        };
        let status = rt.update_device_subscription(target).await?;
        let (doc, fault) = if fabric.local_user().await.is_ok() {
            let lock = push_prefs_lock_for(fabric.as_ref());
            let _guard = lock.lock().await;
            match load_authoritative_doc_for_read_locked(&fabric).await {
                Ok((doc, _, _)) => (doc, None),
                Err(err) => {
                    if let Some(storage_fault) = PushPrefsStorageFault::from_error(&err) {
                        record_push_prefs_fault(fabric.as_ref(), storage_fault.clone());
                        (PushPreferencesDoc::default(), Some(storage_fault))
                    } else {
                        return Err(err);
                    }
                }
            }
        } else {
            (PushPreferencesDoc::default(), None)
        };
        if let Ok((_, pm)) = get_node_fs(node_id) {
            pm.notify_sys_topic(SysWatchTopic::Node);
        }
        let mut merged = merge_doc_into_client_status(status, &doc);
        if let Some(storage_fault) = fault {
            merged.enabled = false;
            merged.preview_enabled = false;
            merged.registration_state = PushRegistrationStateKind::Error;
            merged.last_error = Some(storage_fault.format_status_error());
        }
        Ok(merged)
    })
    .await
}

pub async fn push_trigger_sync(node_id: u64) -> Result<PushClientStatusInfo, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        let Some(rt) = get_node_push_runtime(node_id)? else {
            return Err(ClientError::new(
                ClientErrorCode::Unsupported,
                "push client runtime is unavailable on this platform",
            ));
        };
        let status = rt.trigger_client_sync().await?;
        let (doc, fault) = if fabric.local_user().await.is_ok() {
            let lock = push_prefs_lock_for(fabric.as_ref());
            let _guard = lock.lock().await;
            match load_authoritative_doc_for_read_locked(&fabric).await {
                Ok((doc, _, _)) => (doc, None),
                Err(err) => {
                    if let Some(storage_fault) = PushPrefsStorageFault::from_error(&err) {
                        record_push_prefs_fault(fabric.as_ref(), storage_fault.clone());
                        (PushPreferencesDoc::default(), Some(storage_fault))
                    } else {
                        return Err(err);
                    }
                }
            }
        } else {
            (PushPreferencesDoc::default(), None)
        };
        let mut merged = merge_doc_into_client_status(status, &doc);
        if let Some(storage_fault) = fault {
            merged.enabled = false;
            merged.preview_enabled = false;
            merged.registration_state = PushRegistrationStateKind::Error;
            merged.last_error = Some(storage_fault.format_status_error());
        }
        Ok(merged)
    })
    .await
}

/// Rust-only internal accessor returning preview decryption ring entries for active non-muted
/// domains when preview decryption is enabled.
///
/// SECURITY: Intentionally NOT wired to any `HostAdminOp` command so `notify_aead_key` never
/// crosses the JS/host RPC boundary. Consumed strictly inside Rust by `host-wasm` / mobile JNI.
pub async fn collect_push_preview_ring_entries(
    node_id: u64,
) -> Result<Vec<PushPreviewRingEntry>, ClientError> {
    run_on_runtime(async move {
        let fabric = get_node(node_id)?;
        if let Some(rt) = get_node_push_runtime(node_id)? {
            return rt.collect_preview_ring_entries().await;
        }
        let _ = fabric
            .local_user()
            .await
            .map_err(|e| ClientError::from_fabric("collect preview ring entries", &e))?;
        let doc = {
            let lock = push_prefs_lock_for(fabric.as_ref());
            let _guard = lock.lock().await;
            load_authoritative_doc_for_read_locked(&fabric).await?.0
        };
        if !doc.enabled() || !doc.preview_enabled() {
            return Ok(Vec::new());
        }
        let watches = fabric
            .list_active_domain_notify_watches()
            .await
            .map_err(|e| ClientError::from_fabric("list domain notify watches", &e))?;
        let is_third_party = doc.custom_agent_uri().is_none();
        let mut out = Vec::new();
        for entry in watches {
            if doc.muted_domains().contains(&entry.domain)
                || doc.muted_domains().contains(&entry.parent_domain)
            {
                continue;
            }
            if is_third_party && entry.is_personal && !doc.include_personal_on_third_party() {
                continue;
            }
            let mailbox_id = entry.notify_watch.mailbox_id();
            let envelope_aad = BlindCipherEnvelopeV1::aead_aad(
                mailbox_id,
                entry.notify_watch.write_vk(),
                entry.notify_watch.read_vk(),
            );
            out.push(PushPreviewRingEntry {
                domain: entry.domain,
                mailbox_id: *mailbox_id.as_bytes(),
                notify_aead_key: Zeroizing::new(*entry.notify_aead_key.expose_secret()),
                envelope_aad,
            });
        }
        Ok(out)
    })
    .await
}

#[cfg(test)]
mod tests {
    use peer_fabric::Encoder;

    use super::*;

    fn sample_p256_generator_uncompressed() -> [u8; 65] {
        let mut out = [0u8; 65];
        out[0] = 0x04;
        // NIST P-256 generator G = (Gx, Gy)
        let gx = hex::decode("6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296")
            .expect("gx");
        let gy = hex::decode("4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
            .expect("gy");
        out[1..33].copy_from_slice(&gx);
        out[33..65].copy_from_slice(&gy);
        out
    }

    fn make_public_uri(endpoint: EndpointId, label: Option<&str>) -> String {
        let mut enc = Encoder::with_capacity(256);
        enc.array(5);
        SchemaVersion.encode(&mut enc);
        endpoint.encode(&mut enc);
        enc.array(1);
        enc.text("203.0.114.10:4433");
        enc.bytes(&sample_p256_generator_uncompressed());
        match label {
            Some(l) => enc.text(l),
            None => enc.null(),
        }
        format!(
            "{PUSH_AGENT_URI_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(enc.into_bytes())
        )
    }

    fn make_invite_uri(endpoint: EndpointId, label: Option<&str>, with_token: bool) -> String {
        let mut enc = Encoder::with_capacity(256);
        enc.array(3);
        SchemaVersion.encode(&mut enc);
        enc.array(5);
        SchemaVersion.encode(&mut enc);
        endpoint.encode(&mut enc);
        enc.array(1);
        enc.text("203.0.114.10:4433");
        enc.bytes(&sample_p256_generator_uncompressed());
        match label {
            Some(l) => enc.text(l),
            None => enc.null(),
        }
        let tok = with_token.then(|| BlindAccessTokenPair {
            token_id: [0x55; 16],
            token_secret: Zeroizing::new([0x99; 32]),
        });
        enc.option(tok.as_ref());
        format!(
            "{PUSH_INVITE_URI_PREFIX}{}",
            URL_SAFE_NO_PAD.encode(enc.into_bytes())
        )
    }

    #[test]
    fn push_preferences_doc_roundtrip_redacts_secrets_and_rejects_v2_or_unknown_fields() {
        let ep = EndpointId::from_bytes([0xAB; 32]);
        let invite_uri = make_invite_uri(ep, Some("Home Push"), true);
        let pub_uri = make_public_uri(ep, Some("Public Push"));

        let parsed_pub = parse_push_agent_uri(&pub_uri).expect("parse public uri");
        assert_eq!(parsed_pub.endpoint, ep);
        assert_eq!(parsed_pub.label.as_deref(), Some("Public Push"));
        assert!(!parsed_pub.has_token);

        let mut doc = PushPreferencesDoc::default();
        doc.set_enabled(true);
        doc.set_preview_enabled(true);
        doc.set_include_personal_on_third_party(true);
        let _ = doc
            .set_custom_agent_uri(invite_uri.clone())
            .expect("set invite uri");
        let dom = AccessDomainId::from_bytes([0x77; 32]);
        assert!(doc.set_muted_domain(dom, true).expect("mute domain"));

        // Debug and summary MUST NOT expose raw invite URI / token bytes.
        let dbg = format!("{doc:?}");
        assert!(!dbg.contains(&invite_uri));
        assert!(!dbg.contains("99999999"));
        let summary = doc.summary();
        assert!(summary.enabled);
        assert!(summary.preview_enabled);
        assert!(summary.custom_agent_has_token);
        assert_eq!(
            summary.custom_agent_endpoint_hex.as_deref(),
            Some(hex::encode([0xAB; 32]).as_str())
        );
        assert_eq!(summary.custom_agent_label.as_deref(), Some("Home Push"));
        assert_eq!(summary.muted_domain_ids, vec![hex::encode([0x77; 32])]);

        let encoded = doc.encode_v1().expect("encode v1");
        let decoded = PushPreferencesDoc::decode_v1(&encoded).expect("decode v1");
        assert_eq!(decoded, doc);

        // v2 schema must return StorageVersionTooNew.
        let v2_bytes = br#"{"schema_version":2,"enabled":true}"#;
        let err = PushPreferencesDoc::decode_v1(v2_bytes).expect_err("v2 rejected");
        assert_eq!(err.code, ClientErrorCode::StorageVersionTooNew);

        // Unknown top-level key in v1 must return StorageCorrupt.
        let unknown_key = br#"{"schema_version":1,"enabled":true,"extra":1}"#;
        let err = PushPreferencesDoc::decode_v1(unknown_key).expect_err("unknown key rejected");
        assert_eq!(err.code, ClientErrorCode::StorageCorrupt);
    }

    #[test]
    fn push_rule_and_vapid_subject_validation_enforces_strict_bounds() {
        assert_eq!(
            validate_push_agent_rule_str("NTFY.Example.COM/up*").expect("valid"),
            "ntfy.example.com/up*"
        );
        assert_eq!(
            validate_push_agent_rule_str("*.push.apple.com:443").expect("valid"),
            "*.push.apple.com"
        );
        assert_eq!(
            validate_push_agent_rule_str("push.example.org:8443/up/*").expect("valid"),
            "push.example.org:8443/up"
        );
        assert!(validate_push_agent_rule_str("https://fcm.googleapis.com").is_err());
        assert!(validate_push_agent_rule_str("127.0.0.1/up").is_err());
        assert!(validate_push_agent_rule_str("ntfy.example.com/a*b").is_err());
        assert!(validate_push_agent_rule_str("ntfy.example.com/up/../evil").is_err());

        assert!(validate_push_vapid_subject("mailto:ops@example.com").is_ok());
        assert!(validate_push_vapid_subject("https://push.example.com").is_ok());
        assert!(validate_push_vapid_subject("http://push.example.com").is_err());
        assert!(validate_push_vapid_subject("mailto:no-domain").is_err());
    }
}
