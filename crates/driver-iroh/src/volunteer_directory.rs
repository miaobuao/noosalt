//! HTTP client and wire validation for the optional equal-peer BlindDrop Volunteer & Relay Directory.
//!
//! Security & privacy invariants:
//! - Clients NEVER trust the directory for BlindDrop authority: every bootstrap seed is a raw
//!   canonical CBOR `BlindDhtNodeCardV1` verified by the caller via Ed25519 + S/Kademlia BLAKE3 PoW
//!   + TOFU-pinned `card_vk`.
//! - Relays fetched from the directory are validated (`https://`, or loopback `http://` in tests),
//!   cached on disk for offline resilience (native), and only merged when `use_official_relays` is
//!   enabled by the user.
//! - Only opt-in desktop/CLI volunteers post heartbeats (~45 min interval + on mode change).
//! - Mobile/Web clients only perform read-only CDN-cached `GET /v1/volunteers.json` fetches.

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use iroh::RelayUrl;
use node_substrate::hal::{EndpointId, is_non_public_ip, normalize_ip};
use serde::Deserialize;
#[cfg(not(target_arch = "wasm32"))]
use serde::Serialize;
use url::Url;

/// Optional runtime / compile-time env var pointing at a Volunteer Directory Worker origin.
pub const ENV_VOLUNTEER_DIRECTORY_URL: &str = "SPACE_VOLUNTEER_DIRECTORY_URL";
/// Schema version locked to `1` during development.
pub const VOLUNTEER_SNAPSHOT_SCHEMA_VERSION: u64 = 1;
/// Hard cap on fetched snapshot JSON payload size (256 KiB).
pub const MAX_VOLUNTEER_SNAPSHOT_BYTES: usize = 256 * 1024;
/// Hard cap on cards accepted from a single snapshot.
pub const MAX_VOLUNTEER_SNAPSHOT_CARDS: usize = 256;
/// Hard cap on relays accepted from a single directory snapshot.
pub const MAX_DIRECTORY_SNAPSHOT_RELAYS: usize = 32;
/// Hard cap on public Blind Push Agents accepted from a single directory snapshot.
pub const MAX_DIRECTORY_SNAPSHOT_PUSH_AGENTS: usize = 16;
/// Hard cap on a single volunteer card CBOR payload (4 KiB).
pub const MAX_VOLUNTEER_CARD_CBOR_BYTES: usize = 4096;

const MAX_PUSH_AGENT_ADDRS: usize = 8;
const MAX_PUSH_AGENT_ADDR_BYTES: usize = 256;
const MAX_PUSH_AGENT_LABEL_BYTES: usize = 128;
/// NIST P-256 prime field modulus `p = 2^256 - 2^224 + 2^192 + 2^96 - 1` (little-endian limbs).
const P256_P: [u64; 4] = [
    0xffff_ffff_ffff_ffff,
    0x0000_0000_ffff_ffff,
    0x0000_0000_0000_0000,
    0xffff_ffff_0000_0001,
];
/// NIST P-256 curve parameter `b` (little-endian limbs).
const P256_B: [u64; 4] = [
    0x3bce_3c3e_27d2_604b,
    0x651d_06b0_cc53_b0f6,
    0xb3eb_bd55_7698_86bc,
    0x5ac6_35d8_aa3a_93e7,
];

/// Validated token-free public Blind Push Agent record discovered from a directory snapshot.
///
/// Intentionally omits `serde::Deserialize` and carries no bearer credential or invite URI field
/// so untrusted JSON cannot construct entries directly or smuggle private tokens. Fields are
/// private and only constructible via [`DirectoryPushAgentEntry::new`] or
/// [`parse_directory_snapshot_json`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DirectoryPushAgentEntry {
    endpoint: EndpointId,
    addrs: Vec<String>,
    vapid_public_key: [u8; 65],
    label: Option<String>,
}

impl DirectoryPushAgentEntry {
    /// Constructs a validated token-free public Blind Push Agent entry, enforcing non-zero
    /// endpoint ID, valid uncompressed on-curve NIST P-256 VAPID public key, bounded public
    /// transport addresses (canonicalized for `https://`), and bounded control-free optional label.
    pub fn new(
        endpoint: EndpointId,
        addrs: Vec<String>,
        vapid_public_key: [u8; 65],
        label: Option<String>,
    ) -> Result<Self, String> {
        if endpoint.as_bytes() == &[0u8; 32] {
            return Err("push agent endpoint must be non-zero".into());
        }
        if !is_valid_vapid_public_key(&vapid_public_key) {
            return Err(
                "push agent VAPID public key must be a valid uncompressed P-256 point".into(),
            );
        }
        if addrs.len() > MAX_PUSH_AGENT_ADDRS {
            return Err("push agent exceeds address count cap".into());
        }
        let mut seen_addrs = BTreeSet::new();
        let mut normalized_addrs = Vec::with_capacity(addrs.len());
        for raw_addr in addrs {
            let valid_addr = validate_push_agent_addr(&raw_addr)
                .ok_or_else(|| "push agent address is invalid or non-public".to_owned())?;
            if seen_addrs.insert(valid_addr.clone()) {
                normalized_addrs.push(valid_addr);
            }
        }
        let normalized_label = match label {
            Some(raw_label) => {
                if has_disallowed_label_chars(&raw_label) {
                    return Err("push agent label contains control or format characters".into());
                }
                let trimmed = raw_label.trim();
                if trimmed.is_empty() {
                    None
                } else if trimmed.len() > MAX_PUSH_AGENT_LABEL_BYTES {
                    return Err("push agent label exceeds byte cap".into());
                } else {
                    Some(trimmed.to_owned())
                }
            }
            None => None,
        };
        Ok(Self {
            endpoint,
            addrs: normalized_addrs,
            vapid_public_key,
            label: normalized_label,
        })
    }

    pub const fn endpoint(&self) -> EndpointId {
        self.endpoint
    }

    pub fn addrs(&self) -> &[String] {
        &self.addrs
    }

    pub const fn vapid_public_key(&self) -> &[u8; 65] {
        &self.vapid_public_key
    }

    pub fn label(&self) -> Option<&str> {
        self.label.as_deref()
    }
}

/// Parsed directory snapshot containing validated operator-managed relay URLs, token-free public
/// push agents, and raw canonical `BlindDhtNodeCardV1` CBOR payloads.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DirectorySnapshot {
    pub relays: Vec<RelayUrl>,
    pub push_agents: Vec<DirectoryPushAgentEntry>,
    pub volunteer_cards_cbor: Vec<Vec<u8>>,
}

/// Resolves the optional default volunteer directory URL from runtime env (native) or
/// compile-time env (`option_env!`).
pub fn default_volunteer_directory_url_from_env() -> Option<String> {
    #[cfg(not(target_arch = "wasm32"))]
    let runtime_raw = std::env::var(ENV_VOLUNTEER_DIRECTORY_URL).ok();
    #[cfg(target_arch = "wasm32")]
    let runtime_raw: Option<String> = None;

    runtime_raw
        .or_else(|| option_env!("SPACE_VOLUNTEER_DIRECTORY_URL").map(str::to_owned))
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Validates and normalizes a volunteer directory base URL (`https://...`, or loopback `http://`
/// strictly for local development/tests). Rejects credentials, query strings, and fragments.
pub fn validate_volunteer_directory_url(raw: &str) -> Result<Url, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    let url = Url::parse(trimmed).map_err(|e| format!("invalid volunteer directory URL: {e}"))?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err("volunteer directory URL must not contain credentials".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("volunteer directory URL must not contain query or fragment".into());
    }
    let host = url
        .host_str()
        .ok_or_else(|| "volunteer directory URL missing host".to_owned())?;
    let is_loopback = matches!(host, "127.0.0.1" | "::1" | "[::1]" | "localhost");
    match url.scheme() {
        "https" => {}
        "http" if is_loopback => {}
        other => {
            return Err(format!(
                "volunteer directory URL requires https scheme (got '{other}')"
            ));
        }
    }
    Ok(url)
}

fn validate_directory_relay_url(raw: &str) -> Option<RelayUrl> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let url = Url::parse(trimmed).ok()?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return None;
    }
    let host = url.host_str()?;
    let is_loopback = matches!(host, "127.0.0.1" | "::1" | "[::1]" | "localhost");
    match url.scheme() {
        "https" => {}
        "http" if is_loopback => {}
        _ => return None,
    }
    trimmed.parse::<RelayUrl>().ok()
}

fn decode_fixed_hex<const N: usize>(raw: &str) -> Option<[u8; N]> {
    if raw.len() != N * 2 || !raw.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let mut out = [0u8; N];
    hex::decode_to_slice(raw, &mut out).ok()?;
    Some(out)
}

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

fn is_valid_vapid_public_key(bytes: &[u8; 65]) -> bool {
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
    // Prime-order NIST P-256 has no points with `y == 0`; `x == 0` is valid when on-curve.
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

fn is_unicode_format_char(c: char) -> bool {
    matches!(
        c as u32,
        0x00ad
            | 0x0600..=0x0605
            | 0x061c
            | 0x06dd
            | 0x070f
            | 0x0890..=0x0891
            | 0x08e2
            | 0x180e
            | 0x200b..=0x200f
            | 0x202a..=0x202e
            | 0x2060..=0x2064
            | 0x2066..=0x206f
            | 0xfeff
            | 0xfff9..=0xfffb
            | 0x110bd
            | 0x110cd
            | 0x13430..=0x1343f
            | 0x1bca0..=0x1bca3
            | 0x1d173..=0x1d17a
            | 0xe0001
            | 0xe0020..=0xe007f
    )
}

fn has_disallowed_label_chars(text: &str) -> bool {
    text.chars()
        .any(|c| c.is_control() || is_unicode_format_char(c))
}

fn has_disallowed_addr_chars(text: &str) -> bool {
    text.chars()
        .any(|c| c.is_control() || c.is_whitespace() || is_unicode_format_char(c))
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
    let mut nums = [0u32; 4];
    let mut count = 0usize;
    for part in host.split('.') {
        if count >= nums.len() {
            return false;
        }
        let Some(parsed) = parse_whatwg_ipv4_number(part) else {
            return false;
        };
        nums[count] = parsed;
        count += 1;
    }
    if count == 0 {
        return false;
    }
    let last_idx = count - 1;
    for &n in &nums[..last_idx] {
        if n > 255 {
            return false;
        }
    }
    let last_limit: u64 = 1u64 << (8 * (5 - count));
    u64::from(nums[last_idx]) < last_limit
}

fn is_valid_port_str(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 5 || raw.starts_with('0') {
        return false;
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    raw.parse::<u16>().is_ok_and(|port| port != 0)
}

fn is_valid_dns_tld(tld: &str) -> bool {
    let is_alpha = tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_lowercase());
    let is_punycode = tld.starts_with("xn--")
        && tld.len() >= 5
        && tld
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    is_alpha || is_punycode
}

fn is_public_push_agent_host(raw_host: &str) -> bool {
    if raw_host.is_empty() || has_disallowed_addr_chars(raw_host) {
        return false;
    }

    if raw_host.starts_with('[') || raw_host.ends_with(']') {
        let Some(inner) = raw_host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
            return false;
        };
        let Ok(v6) = inner.parse::<Ipv6Addr>() else {
            return false;
        };
        return !is_non_public_ip(normalize_ip(IpAddr::V6(v6)));
    }

    let raw_lower = raw_host.to_ascii_lowercase();

    // Check IPv4, IPv6, and WHATWG IPv4 literals BEFORE stripping any trailing dot.
    if let Ok(v4) = raw_lower.parse::<Ipv4Addr>() {
        return !is_non_public_ip(IpAddr::V4(v4));
    }

    if raw_lower.contains(':') {
        let Ok(v6) = raw_lower.parse::<Ipv6Addr>() else {
            return false;
        };
        return !is_non_public_ip(normalize_ip(IpAddr::V6(v6)));
    }

    // Reject non-canonical WHATWG IPv4 literals (octal, hex, shortened decimal).
    if is_whatwg_ipv4_literal(&raw_lower) {
        return false;
    }

    let (lower, has_trailing_dot) = match raw_lower.strip_suffix('.') {
        Some(stripped) => (stripped, true),
        None => (raw_lower.as_str(), false),
    };

    // Reject trailing-dot IPv4 / WHATWG IPv4 literals (e.g. `93.184.216.34.`, `127.0.0.1.`, `0x7f.0.0.1.`).
    if has_trailing_dot && (lower.parse::<Ipv4Addr>().is_ok() || is_whatwg_ipv4_literal(lower)) {
        return false;
    }

    if lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "local"
        || lower.ends_with(".local")
        || lower == "internal"
        || lower.ends_with(".internal")
        || lower == "home.arpa"
        || lower.ends_with(".home.arpa")
        || lower == "localdomain"
        || lower.ends_with(".localdomain")
    {
        return false;
    }

    let mut label_count = 0usize;
    let mut last_label = "";
    for label in lower.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return false;
        }
        label_count += 1;
        last_label = label;
    }
    label_count >= 2 && is_valid_dns_tld(last_label)
}

fn validate_raw_https_authority(raw_authority: &str) -> bool {
    if raw_authority.is_empty() {
        return false;
    }
    if raw_authority.starts_with('[') {
        let Some(close_idx) = raw_authority.find(']') else {
            return false;
        };
        let raw_host = &raw_authority[..=close_idx];
        let rest = &raw_authority[close_idx + 1..];
        if !rest.is_empty() {
            let Some(raw_port) = rest.strip_prefix(':') else {
                return false;
            };
            if !is_valid_port_str(raw_port) {
                return false;
            }
        }
        return is_public_push_agent_host(raw_host);
    }
    if raw_authority.contains(['[', ']']) {
        return false;
    }
    if let Some((raw_host, raw_port)) = raw_authority.split_once(':') {
        if raw_port.contains(':') || !is_valid_port_str(raw_port) {
            return false;
        }
        return is_public_push_agent_host(raw_host);
    }
    is_public_push_agent_host(raw_authority)
}

fn validate_push_agent_addr(raw: &str) -> Option<String> {
    if raw.is_empty() || raw.len() > MAX_PUSH_AGENT_ADDR_BYTES || has_disallowed_addr_chars(raw) {
        return None;
    }

    if raw.contains("://") {
        if raw.contains(['\\', '@', '%', '?', '#']) {
            return None;
        }
        let after_scheme = raw.strip_prefix("https://")?;
        if after_scheme.is_empty() || after_scheme.starts_with('/') {
            return None;
        }
        let raw_authority = if let Some(slash_idx) = after_scheme.find('/') {
            let raw_path = &after_scheme[slash_idx..];
            if raw_path != "/" {
                return None;
            }
            &after_scheme[..slash_idx]
        } else {
            after_scheme
        };
        if !validate_raw_https_authority(raw_authority) {
            return None;
        }

        let url = Url::parse(raw).ok()?;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
            || url.path() != "/"
            || url.port() == Some(0)
        {
            return None;
        }
        let host = url.host_str()?;
        if !is_public_push_agent_host(host) {
            return None;
        }
        let canonical_host = host.strip_suffix('.').unwrap_or(host);
        let canonical_origin = match url.port() {
            Some(port) => format!("https://{canonical_host}:{port}"),
            None => format!("https://{canonical_host}"),
        };
        if canonical_origin.len() > MAX_PUSH_AGENT_ADDR_BYTES {
            return None;
        }
        return Some(canonical_origin);
    }

    if raw.contains(['?', '#', '@', '/', '\\', '%']) {
        return None;
    }

    if let Some(after_open) = raw.strip_prefix('[') {
        let (inner, rest) = after_open.split_once(']')?;
        if !rest.is_empty() {
            let port_str = rest.strip_prefix(':')?;
            if !is_valid_port_str(port_str) {
                return None;
            }
        }
        let v6: Ipv6Addr = inner.parse().ok()?;
        if is_non_public_ip(normalize_ip(IpAddr::V6(v6))) {
            return None;
        }
        return Some(raw.to_owned());
    }

    if let Some((host, port_str)) = raw.split_once(':') {
        if port_str.contains(':') {
            // Bare IPv6 literal without brackets.
            let v6: Ipv6Addr = raw.parse().ok()?;
            if is_non_public_ip(normalize_ip(IpAddr::V6(v6))) {
                return None;
            }
            return Some(raw.to_owned());
        }
        if !is_valid_port_str(port_str) || !is_public_push_agent_host(host) {
            return None;
        }
        return Some(raw.to_owned());
    }

    if !is_public_push_agent_host(raw) {
        return None;
    }
    Some(raw.to_owned())
}

fn validate_directory_push_agent(item: PushAgentItemWire) -> Option<DirectoryPushAgentEntry> {
    let endpoint_bytes = decode_fixed_hex::<32>(&item.endpoint_hex)?;
    let endpoint = EndpointId::from_bytes(endpoint_bytes);
    let vapid_public_key = decode_fixed_hex::<65>(&item.vapid_public_key_hex)?;
    DirectoryPushAgentEntry::new(endpoint, item.addrs, vapid_public_key, item.label).ok()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotWire {
    version: u64,
    #[serde(default)]
    relays: Vec<String>,
    #[serde(default)]
    push_agents: Vec<PushAgentItemWire>,
    #[serde(default)]
    volunteers: Vec<SnapshotItemWire>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct PushAgentItemWire {
    endpoint_hex: String,
    addrs: Vec<String>,
    vapid_public_key_hex: String,
    #[serde(default)]
    label: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotItemWire {
    card_cbor_hex: String,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HeartbeatReqWire {
    card_cbor_hex: String,
}

/// Parses a `GET /v1/volunteers.json` snapshot payload into validated relay URLs, token-free
/// public push agents, and raw canonical `BlindDhtNodeCardV1` CBOR card bytes.
pub fn parse_directory_snapshot_json(raw: &str) -> Result<DirectorySnapshot, String> {
    if raw.len() > MAX_VOLUNTEER_SNAPSHOT_BYTES {
        return Err("volunteer snapshot exceeds byte cap".into());
    }
    let doc: SnapshotWire =
        serde_json::from_str(raw).map_err(|e| format!("invalid volunteer snapshot JSON: {e}"))?;
    if doc.version != VOLUNTEER_SNAPSHOT_SCHEMA_VERSION {
        return Err(format!(
            "unsupported volunteer snapshot version {}",
            doc.version
        ));
    }
    if doc.volunteers.len() > MAX_VOLUNTEER_SNAPSHOT_CARDS {
        return Err("volunteer snapshot exceeds card count cap".into());
    }

    let mut seen_relays = BTreeSet::new();
    let mut relays = Vec::new();
    for raw_relay in doc.relays.into_iter().take(MAX_DIRECTORY_SNAPSHOT_RELAYS) {
        if let Some(parsed) = validate_directory_relay_url(&raw_relay)
            && seen_relays.insert(parsed.clone())
        {
            relays.push(parsed);
        }
    }

    let mut seen_push_agents = BTreeSet::new();
    let mut push_agents = Vec::new();
    for item in doc.push_agents {
        if push_agents.len() >= MAX_DIRECTORY_SNAPSHOT_PUSH_AGENTS {
            break;
        }
        if let Some(entry) = validate_directory_push_agent(item)
            && seen_push_agents.insert(entry.endpoint())
        {
            push_agents.push(entry);
        }
    }

    let mut volunteer_cards_cbor = Vec::with_capacity(doc.volunteers.len());
    for item in doc.volunteers {
        let hex_str = item.card_cbor_hex.trim();
        if hex_str.is_empty() || hex_str.len() > MAX_VOLUNTEER_CARD_CBOR_BYTES * 2 {
            continue;
        }
        if let Ok(bytes) = hex::decode(hex_str)
            && !bytes.is_empty()
            && bytes.len() <= MAX_VOLUNTEER_CARD_CBOR_BYTES
        {
            volunteer_cards_cbor.push(bytes);
        }
    }
    Ok(DirectorySnapshot {
        relays,
        push_agents,
        volunteer_cards_cbor,
    })
}

/// Convenience helper returning only the volunteer card CBOR payloads from a snapshot JSON string.
pub fn parse_volunteer_snapshot_json(raw: &str) -> Result<Vec<Vec<u8>>, String> {
    parse_directory_snapshot_json(raw).map(|snap| snap.volunteer_cards_cbor)
}

fn build_endpoint_url(base_url: &str, suffix: &str) -> Result<Url, String> {
    let base = validate_volunteer_directory_url(base_url)?;
    let joined = format!("{}{suffix}", base.as_str().trim_end_matches('/'));
    Url::parse(&joined).map_err(|e| format!("build directory endpoint URL: {e}"))
}

#[cfg(not(target_arch = "wasm32"))]
fn build_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| format!("build directory http client: {e}"))
}

/// Fetches raw snapshot JSON and parses validated relays, token-free public push agents, and
/// volunteer cards from `GET <base>/v1/volunteers.json` (Native HTTPS via `reqwest`).
#[cfg(not(target_arch = "wasm32"))]
pub async fn fetch_directory_snapshot(
    base_url: &str,
) -> Result<(String, DirectorySnapshot), String> {
    let url = build_endpoint_url(base_url, "/v1/volunteers.json")?;
    let client = build_http_client()?;
    let resp = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| format!("fetch volunteer directory: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "volunteer directory returned HTTP {}",
            resp.status().as_u16()
        ));
    }
    if let Some(len) = resp.content_length()
        && len > MAX_VOLUNTEER_SNAPSHOT_BYTES as u64
    {
        return Err("volunteer snapshot Content-Length exceeds cap".into());
    }
    let bytes = resp
        .bytes()
        .await
        .map_err(|e| format!("read volunteer directory body: {e}"))?;
    if bytes.len() > MAX_VOLUNTEER_SNAPSHOT_BYTES {
        return Err("volunteer snapshot body exceeds cap".into());
    }
    let text = String::from_utf8(bytes.to_vec())
        .map_err(|_| "volunteer snapshot is not UTF-8".to_owned())?;
    let parsed = parse_directory_snapshot_json(&text)?;
    Ok((text, parsed))
}

/// Fetches raw snapshot JSON and parses validated relays, token-free public push agents, and
/// volunteer cards from `GET <base>/v1/volunteers.json` (Web/WASM via `globalThis.fetch`).
#[cfg(target_arch = "wasm32")]
pub async fn fetch_directory_snapshot(
    base_url: &str,
) -> Result<(String, DirectorySnapshot), String> {
    use wasm_bindgen::{JsCast, JsValue};

    let url = build_endpoint_url(base_url, "/v1/volunteers.json")?;
    let global = js_sys::global();
    let fetch_fn = js_sys::Reflect::get(&global, &JsValue::from_str("fetch"))
        .map_err(|_| "globalThis.fetch unavailable".to_owned())?
        .dyn_into::<js_sys::Function>()
        .map_err(|_| "globalThis.fetch is not callable".to_owned())?;
    let fetch_promise = fetch_fn
        .call1(&global, &JsValue::from_str(url.as_str()))
        .map_err(|_| "fetch directory threw synchronously".to_owned())?
        .dyn_into::<js_sys::Promise>()
        .map_err(|_| "fetch directory did not return Promise".to_owned())?;
    let resp = wasm_bindgen_futures::JsFuture::from(fetch_promise)
        .await
        .map_err(|_| "fetch directory failed".to_owned())?;
    let ok = js_sys::Reflect::get(&resp, &JsValue::from_str("ok"))
        .ok()
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    if !ok {
        let status = js_sys::Reflect::get(&resp, &JsValue::from_str("status"))
            .ok()
            .and_then(|v| v.as_f64());
        return Err(format!("volunteer directory returned HTTP {status:?}"));
    }
    let ab_fn = js_sys::Reflect::get(&resp, &JsValue::from_str("arrayBuffer"))
        .map_err(|_| "Response.arrayBuffer missing".to_owned())?
        .dyn_into::<js_sys::Function>()
        .map_err(|_| "Response.arrayBuffer is not callable".to_owned())?;
    let ab_promise = ab_fn
        .call0(&resp)
        .map_err(|_| "Response.arrayBuffer() threw".to_owned())?
        .dyn_into::<js_sys::Promise>()
        .map_err(|_| "arrayBuffer() did not return Promise".to_owned())?;
    let buf = wasm_bindgen_futures::JsFuture::from(ab_promise)
        .await
        .map_err(|_| "Response.arrayBuffer() rejected".to_owned())?;
    let arr = js_sys::Uint8Array::new(&buf);
    if (arr.byte_length() as usize) > MAX_VOLUNTEER_SNAPSHOT_BYTES {
        return Err("volunteer snapshot body exceeds cap".into());
    }
    let bytes = arr.to_vec();
    let text =
        String::from_utf8(bytes).map_err(|_| "volunteer snapshot is not UTF-8".to_owned())?;
    let parsed = parse_directory_snapshot_json(&text)?;
    Ok((text, parsed))
}

/// Fetches raw canonical `BlindDhtNodeCardV1` CBOR payloads from `GET <base>/v1/volunteers.json`.
#[cfg(not(target_arch = "wasm32"))]
pub async fn fetch_volunteer_cards_cbor(base_url: &str) -> Result<Vec<Vec<u8>>, String> {
    fetch_directory_snapshot(base_url)
        .await
        .map(|(_, snap)| snap.volunteer_cards_cbor)
}

/// Reads and validates a cached directory snapshot JSON file from disk for offline resilience.
#[cfg(not(target_arch = "wasm32"))]
pub fn read_cached_directory_snapshot(
    path: &std::path::Path,
) -> Result<Option<DirectorySnapshot>, String> {
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read cached directory snapshot: {e}")),
    };
    parse_directory_snapshot_json(&raw).map(Some)
}

/// Atomically persists a validated directory snapshot JSON document to disk.
#[cfg(not(target_arch = "wasm32"))]
pub fn write_cached_directory_snapshot(
    path: &std::path::Path,
    raw_json: &str,
) -> Result<(), String> {
    let _ = parse_directory_snapshot_json(raw_json)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create directory snapshot cache parent: {e}"))?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, raw_json.as_bytes())
        .map_err(|e| format!("write directory snapshot cache temp: {e}"))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("commit directory snapshot cache: {e}"))?;
    Ok(())
}

/// Posts a signed canonical `BlindDhtNodeCardV1` CBOR payload to `POST <base>/v1/heartbeat`.
#[cfg(not(target_arch = "wasm32"))]
pub async fn post_volunteer_heartbeat_cbor(base_url: &str, card_cbor: &[u8]) -> Result<(), String> {
    if card_cbor.is_empty() || card_cbor.len() > MAX_VOLUNTEER_CARD_CBOR_BYTES {
        return Err("volunteer card CBOR size out of bounds".into());
    }
    let url = build_endpoint_url(base_url, "/v1/heartbeat")?;
    let client = build_http_client()?;
    let body = HeartbeatReqWire {
        card_cbor_hex: hex::encode(card_cbor),
    };
    let payload =
        serde_json::to_vec(&body).map_err(|e| format!("encode volunteer heartbeat JSON: {e}"))?;
    let resp = client
        .post(url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(payload)
        .send()
        .await
        .map_err(|e| format!("post volunteer heartbeat: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "volunteer heartbeat rejected with HTTP {}",
            resp.status().as_u16()
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_url_enforces_https_except_loopback() {
        assert!(validate_volunteer_directory_url("https://dir.example.com").is_ok());
        assert!(validate_volunteer_directory_url("http://127.0.0.1:8787/").is_ok());
        assert!(validate_volunteer_directory_url("http://dir.example.com").is_err());
        assert!(validate_volunteer_directory_url("https://user:pass@dir.example.com").is_err());
        assert!(validate_volunteer_directory_url("https://dir.example.com?a=1").is_err());
    }

    #[test]
    fn parse_snapshot_enforces_version_decodes_relays_and_hex() {
        let ok_json = r#"{"version":1,"generatedAtMs":1,"ttlSeconds":300,"relays":["https://relay.example.com:8443","http://insecure.example.com","https://relay.example.com:8443"],"volunteers":[{"cardCborHex":"010203","uptimeSec":10}]}"#;
        let snap = parse_directory_snapshot_json(ok_json).expect("valid snapshot");
        assert_eq!(snap.volunteer_cards_cbor, vec![vec![1, 2, 3]]);
        assert_eq!(snap.relays.len(), 1);
        assert_eq!(snap.relays[0].as_str(), "https://relay.example.com:8443/");

        let bad_ver = r#"{"version":2,"volunteers":[]}"#;
        assert!(parse_directory_snapshot_json(bad_ver).is_err());
        assert!(snap.push_agents.is_empty());
    }

    const VALID_P256_G_HEX: &str = "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
    /// Valid NIST P-256 curve point with `x == 0` (`y^2 == b mod p`).
    const VALID_P256_X_ZERO_HEX: &str = "04000000000000000000000000000000000000000000000000000000000000000066485c780e2f83d72433bd5d84a06bb6541c2af31dae871728bf856a174f93f4";

    fn push_agent_json(
        ep_hex: &str,
        addrs: &[&str],
        vapid_hex: &str,
        label: Option<&str>,
    ) -> String {
        let mut obj = serde_json::json!({
            "endpointHex": ep_hex,
            "addrs": addrs,
            "vapidPublicKeyHex": vapid_hex,
        });
        if let Some(lbl) = label {
            obj["label"] = serde_json::json!(lbl);
        }
        obj.to_string()
    }

    #[test]
    fn parse_snapshot_parses_valid_push_agents_deduplicates_and_enforces_cap() {
        let ep1 = "11".repeat(32);
        let ep2 = "22".repeat(32);
        let json = format!(
            r#"{{"version":1,"generatedAtMs":1,"ttlSeconds":300,"relays":[],"volunteers":[],"pushAgents":[{},{},{}]}}"#,
            push_agent_json(
                &ep1,
                &[
                    "93.184.216.34:4433",
                    "[2606:4700:4700::1111]:4433",
                    "[::ffff:93.184.216.34]:4433",
                    "https://RELAY.EXAMPLE.COM:8443/",
                    "https://RELAY.EXAMPLE.COM:443/",
                    "https://[2606:4700:4700:0::1111]:443/",
                    "push.example.com:4433",
                    "push.xn--p1ai:4433",
                ],
                VALID_P256_G_HEX,
                Some("  Primary Agent  "),
            ),
            // Duplicate EndpointId must be ignored so the first entry wins.
            push_agent_json(&ep1, &["1.1.1.1:4433"], VALID_P256_G_HEX, Some("Duplicate")),
            // Valid on-curve P-256 point with x == 0 must be accepted.
            push_agent_json(&ep2, &[], VALID_P256_X_ZERO_HEX, Some("   ")),
        );

        let snap = parse_directory_snapshot_json(&json).expect("valid snapshot");
        assert_eq!(snap.push_agents.len(), 2);

        let expected_vapid: [u8; 65] = hex::decode(VALID_P256_G_HEX)
            .expect("valid hex")
            .try_into()
            .expect("65 bytes");
        let expected_x_zero_vapid: [u8; 65] = hex::decode(VALID_P256_X_ZERO_HEX)
            .expect("valid hex")
            .try_into()
            .expect("65 bytes");

        assert_eq!(
            snap.push_agents[0].endpoint(),
            EndpointId::from_bytes([0x11; 32])
        );
        assert_eq!(
            snap.push_agents[0].addrs(),
            &[
                "93.184.216.34:4433",
                "[2606:4700:4700::1111]:4433",
                "[::ffff:93.184.216.34]:4433",
                "https://relay.example.com:8443",
                "https://relay.example.com",
                "https://[2606:4700:4700::1111]",
                "push.example.com:4433",
                "push.xn--p1ai:4433",
            ]
        );
        assert_eq!(snap.push_agents[0].vapid_public_key(), &expected_vapid);
        assert_eq!(snap.push_agents[0].label(), Some("Primary Agent"));

        assert_eq!(
            snap.push_agents[1].endpoint(),
            EndpointId::from_bytes([0x22; 32])
        );
        assert!(snap.push_agents[1].addrs().is_empty());
        assert_eq!(
            snap.push_agents[1].vapid_public_key(),
            &expected_x_zero_vapid
        );
        assert_eq!(snap.push_agents[1].label(), None);

        // Validated constructor enforces the same invariants directly.
        let constructed = DirectoryPushAgentEntry::new(
            EndpointId::from_bytes([0x11; 32]),
            vec![
                "https://RELAY.EXAMPLE.COM:443/".to_owned(),
                "https://relay.example.com".to_owned(),
            ],
            expected_vapid,
            Some("  Edge  ".to_owned()),
        )
        .expect("valid constructed entry");
        assert_eq!(constructed.addrs(), &["https://relay.example.com"]);
        assert_eq!(constructed.label(), Some("Edge"));

        assert!(
            DirectoryPushAgentEntry::new(
                EndpointId::from_bytes([0u8; 32]),
                vec![],
                expected_vapid,
                None,
            )
            .is_err()
        );
        let mut off_curve = expected_vapid;
        off_curve[64] ^= 0x01;
        assert!(
            DirectoryPushAgentEntry::new(
                EndpointId::from_bytes([0x11; 32]),
                vec![],
                off_curve,
                None,
            )
            .is_err()
        );

        // 20 valid unique entries must be capped at MAX_DIRECTORY_SNAPSHOT_PUSH_AGENTS (16).
        let many: Vec<String> = (1u8..=20)
            .map(|i| push_agent_json(&format!("{i:02x}").repeat(32), &[], VALID_P256_G_HEX, None))
            .collect();
        let capped_json = format!(r#"{{"version":1,"pushAgents":[{}]}}"#, many.join(","));
        let capped_snap = parse_directory_snapshot_json(&capped_json).expect("capped snapshot");
        assert_eq!(
            capped_snap.push_agents.len(),
            MAX_DIRECTORY_SNAPSHOT_PUSH_AGENTS
        );
        assert_eq!(
            capped_snap.push_agents[0].endpoint(),
            EndpointId::from_bytes([1u8; 32])
        );
        assert_eq!(
            capped_snap.push_agents[MAX_DIRECTORY_SNAPSHOT_PUSH_AGENTS - 1].endpoint(),
            EndpointId::from_bytes([16u8; 32])
        );
    }

    #[test]
    fn parse_snapshot_fails_closed_on_unknown_token_or_uri_fields() {
        let ep = "33".repeat(32);
        let with_token = format!(
            r#"{{"version":1,"pushAgents":[{{"endpointHex":"{ep}","addrs":["93.184.216.34:4433"],"vapidPublicKeyHex":"{VALID_P256_G_HEX}","token":"secret-bearer"}}]}}"#
        );
        assert!(parse_directory_snapshot_json(&with_token).is_err());

        let with_uri = format!(
            r#"{{"version":1,"pushAgents":[{{"endpointHex":"{ep}","addrs":["93.184.216.34:4433"],"vapidPublicKeyHex":"{VALID_P256_G_HEX}","uri":"push-invite://v1/secret"}}]}}"#
        );
        assert!(parse_directory_snapshot_json(&with_uri).is_err());
    }

    #[test]
    fn parse_snapshot_rejects_private_addrs_invalid_vapid_zero_endpoint_and_bad_labels() {
        let valid_ep = "44".repeat(32);
        // Flip the least-significant bit of generator G to produce a well-formed off-curve point.
        let mut flipped_g: [u8; 65] = hex::decode(VALID_P256_G_HEX)
            .expect("valid hex")
            .try_into()
            .expect("65 bytes");
        flipped_g[64] ^= 0x01;
        let flipped_g_hex = hex::encode(flipped_g);

        // Off-curve point `04 || 00..01 || 00..01`.
        let one_one_off_curve = format!("04{}01{}01", "00".repeat(31), "00".repeat(31));

        let mut bad_entries: Vec<String> = vec![
            // All-zero, wrong-length, and uppercase endpoints
            push_agent_json(
                &"00".repeat(32),
                &["93.184.216.34:4433"],
                VALID_P256_G_HEX,
                None,
            ),
            push_agent_json(
                &"44".repeat(31),
                &["93.184.216.34:4433"],
                VALID_P256_G_HEX,
                None,
            ),
            push_agent_json(
                &"AB".repeat(32),
                &["93.184.216.34:4433"],
                VALID_P256_G_HEX,
                None,
            ),
            // Invalid / off-curve / uppercase VAPID public keys
            push_agent_json(
                &valid_ep,
                &["93.184.216.34:4433"],
                &VALID_P256_G_HEX.to_ascii_uppercase(),
                None,
            ),
            push_agent_json(
                &valid_ep,
                &["93.184.216.34:4433"],
                &format!("02{}", &VALID_P256_G_HEX[2..]),
                None,
            ),
            push_agent_json(
                &valid_ep,
                &["93.184.216.34:4433"],
                &format!("03{}", &VALID_P256_G_HEX[2..]),
                None,
            ),
            push_agent_json(
                &valid_ep,
                &["93.184.216.34:4433"],
                &format!("04{}", "00".repeat(64)),
                None,
            ),
            push_agent_json(
                &valid_ep,
                &["93.184.216.34:4433"],
                &format!("04{}{}", "00".repeat(32), "11".repeat(32)),
                None,
            ),
            push_agent_json(
                &valid_ep,
                &["93.184.216.34:4433"],
                &format!("04{}{}", "11".repeat(32), "00".repeat(32)),
                None,
            ),
            push_agent_json(&valid_ep, &["93.184.216.34:4433"], &one_one_off_curve, None),
            push_agent_json(&valid_ep, &["93.184.216.34:4433"], &flipped_g_hex, None),
            push_agent_json(
                &valid_ep,
                &["93.184.216.34:4433"],
                &format!("04{}", "ff".repeat(64)),
                None,
            ),
            push_agent_json(
                &valid_ep,
                &["93.184.216.34:4433"],
                &VALID_P256_G_HEX[..128],
                None,
            ),
            // Bad labels (ASCII/Unicode controls, format chars, and > 128 bytes)
            push_agent_json(
                &valid_ep,
                &["93.184.216.34:4433"],
                VALID_P256_G_HEX,
                Some("Agent\r\nBad"),
            ),
            push_agent_json(
                &valid_ep,
                &["93.184.216.34:4433"],
                VALID_P256_G_HEX,
                Some("\tLeadingTab"),
            ),
            push_agent_json(
                &valid_ep,
                &["93.184.216.34:4433"],
                VALID_P256_G_HEX,
                Some("Agent\u{0085}C1"),
            ),
            push_agent_json(
                &valid_ep,
                &["93.184.216.34:4433"],
                VALID_P256_G_HEX,
                Some("Agent\u{202e}Bidi"),
            ),
            push_agent_json(
                &valid_ep,
                &["93.184.216.34:4433"],
                VALID_P256_G_HEX,
                Some(&"a".repeat(129)),
            ),
        ];

        for bad_addr in [
            "",
            "127.0.0.1:4433",
            "10.0.0.1:4433",
            "172.16.0.1:4433",
            "192.168.1.5:4433",
            "169.254.169.254:4433",
            "0.0.0.0:4433",
            "93.184.216.34:0",
            "93.184.216.34:04433",
            "[93.184.216.34]",
            "[93.184.216.34]:4433",
            "[::1]:4433",
            "[::]:4433",
            "[fe80::1]:4433",
            "[fc00::1]:4433",
            "[fd12::1]:4433",
            "[::ffff:127.0.0.1]:4433",
            "[::ffff:10.0.0.1]:4433",
            "[::ffff:192.168.1.5]:4433",
            "[2606:4700:4700::1111]:04433",
            "::ffff:10.0.0.1",
            "localhost:4433",
            "LOCALHOST.",
            "home.arpa",
            "a.home.arpa",
            "https://home.arpa/",
            "localdomain",
            "host.localdomain:4433",
            "https://localdomain/",
            "93.184.216.34.",
            "93.184.216.34.:4433",
            "127.0.0.1.",
            "0x7f.0.0.1.",
            "https://93.184.216.34./",
            "127.0.0.0x100:4433",
            "https://127.0.0.0x100/",
            "https://localhost:8443/",
            "https://agent.local/",
            "https://[::ffff:127.0.0.1]:8443/",
            "0177.0.0.1:4433",
            "2130706433:4433",
            "0x7f000001:4433",
            "http://relay.example.com/",
            "HTTPS://relay.example.com/",
            "push-invite://v1/secret",
            "https://relay.example.com/?token=secret",
            "https://relay.example.com/%3Ftoken=secret",
            "https://relay.example.com/invite/secret",
            "https://relay.example.com//",
            "https://relay.example.com/.",
            "https://user:pass@relay.example.com/",
            "https://@93.184.216.34/",
            "https://:@93.184.216.34/",
            "https://93.184.216.34\\@127.0.0.1",
            "https:///93.184.216.34",
            "https://0x5db8d822/",
            "https://1572395042/",
            "https://relay.example.com:00443/",
            "https://relay.example.com:/",
            "93.184.216.34:4433\n",
            "93.184.216.34:4433\u{0085}",
            "93.184.216.34:4433\u{200b}",
            "\u{00a0}93.184.216.34:4433",
            "93.184.216.34\u{3000}:4433",
        ] {
            bad_entries.push(push_agent_json(
                &valid_ep,
                &[bad_addr],
                VALID_P256_G_HEX,
                None,
            ));
        }

        // Mixed public + private addr must reject the entire entry.
        bad_entries.push(push_agent_json(
            &valid_ep,
            &["93.184.216.34:4433", "10.0.0.1:4433"],
            VALID_P256_G_HEX,
            None,
        ));
        // More than 8 addrs must reject the entire entry.
        bad_entries.push(push_agent_json(
            &valid_ep,
            &[
                "93.184.216.1:4433",
                "93.184.216.2:4433",
                "93.184.216.3:4433",
                "93.184.216.4:4433",
                "93.184.216.5:4433",
                "93.184.216.6:4433",
                "93.184.216.7:4433",
                "93.184.216.8:4433",
                "93.184.216.9:4433",
            ],
            VALID_P256_G_HEX,
            None,
        ));
        // Overlong addr (> 256 bytes) must reject the entire entry.
        let overlong = format!("https://{}.example.com", "a".repeat(250));
        bad_entries.push(push_agent_json(
            &valid_ep,
            &[&overlong],
            VALID_P256_G_HEX,
            None,
        ));

        for entry_json in bad_entries {
            let doc = format!(r#"{{"version":1,"pushAgents":[{entry_json}]}}"#);
            let snap = parse_directory_snapshot_json(&doc).expect(
                "malformed push agent entry should be dropped rather than crashing snapshot",
            );
            assert!(
                snap.push_agents.is_empty(),
                "expected entry to be rejected: {entry_json}"
            );
        }
    }
}
