//! Linear-time, zero-regex Web Push / UnifiedPush endpoint rule matching and URL validation.
//!
//! Security properties:
//! - Enforces strict `https://` scheme, ASCII DNS hostnames, zero credentials/fragments/backslashes,
//!   zero trailing dots, and zero IPv4/IPv6 literals (including octal, hex, and decimal WHATWG forms).
//! - Blocks reserved local/internal domains (`localhost`, `*.localhost`, `*.local`, `*.internal`,
//!   `home.arpa`, `*.home.arpa`) unless `mode == PushAgentMode::Private && allow_private_lan_targets`.
//! - Public mode unconditionally enforces port `443` and excludes open relays like `ntfy.sh` from
//!   [`default_public_push_rules`].

use std::fmt;
use std::net::IpAddr;
use std::num::NonZeroU16;
use std::str::FromStr;

use node_substrate::{DecodeError, Decoder, Encoder, SchemaVersion, WireValue};
use url::Url;

use crate::wire::PushAgentMode;

/// Hard length cap for a push endpoint URL (`2048 B`).
pub const MAX_PUSH_ENDPOINT_URL_BYTES: usize = 2048;
/// Maximum DNS hostname length per RFC 1035.
pub const MAX_DNS_HOST_BYTES: usize = 253;
/// Maximum DNS label length per RFC 1035.
pub const MAX_DNS_LABEL_BYTES: usize = 63;
/// Maximum rule path prefix length.
pub const MAX_RULE_PATH_PREFIX_BYTES: usize = 256;

/// Errors raised while validating a [`PushTargetRule`] or candidate push endpoint URL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PushRuleError {
    AgentDisabled,
    UrlTooLong,
    InvalidScheme,
    DisallowedCharacters,
    CredentialsForbidden,
    FragmentForbidden,
    IpLiteralForbidden,
    TrailingDotForbidden,
    InvalidHost,
    InvalidPort,
    NonDefaultPortInPublicMode,
    ReservedLocalHost,
    TargetNotAllowed,
    InvalidRule(String),
}

impl fmt::Display for PushRuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AgentDisabled => f.write_str("push agent is disabled"),
            Self::UrlTooLong => f.write_str("push endpoint URL exceeds maximum length"),
            Self::InvalidScheme => f.write_str("push endpoint URL must use https://"),
            Self::DisallowedCharacters => {
                f.write_str("push endpoint URL contains control, whitespace, non-ASCII, or backslash characters")
            }
            Self::CredentialsForbidden => f.write_str("credentials in push URL are forbidden"),
            Self::FragmentForbidden => f.write_str("fragments in push URL are forbidden"),
            Self::IpLiteralForbidden => f.write_str("IP literals in push URL host are forbidden"),
            Self::TrailingDotForbidden => {
                f.write_str("trailing dot in push URL host is forbidden")
            }
            Self::InvalidHost => f.write_str("invalid ASCII DNS hostname in push URL"),
            Self::InvalidPort => f.write_str("invalid port in push URL"),
            Self::NonDefaultPortInPublicMode => {
                f.write_str("public push agent only permits HTTPS port 443")
            }
            Self::ReservedLocalHost => {
                f.write_str("local or internal hostname is forbidden by push policy")
            }
            Self::TargetNotAllowed => {
                f.write_str("push endpoint URL does not match any allowed push target rule")
            }
            Self::InvalidRule(msg) => write!(f, "invalid push target rule: {msg}"),
        }
    }
}

impl std::error::Error for PushRuleError {}

/// Validated ASCII DNS host matcher (zero regex, linear time).
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PushHostPattern {
    /// Exact lowercase ASCII hostname match (e.g., `fcm.googleapis.com`).
    Exact(String),
    /// Single leading wildcard matching one or more valid DNS labels strictly below `suffix`
    /// (e.g., `*.push.apple.com` matches `api.push.apple.com` and `a.b.push.apple.com`, but NOT
    /// bare `push.apple.com`).
    WildcardSubdomain(String),
}

impl PushHostPattern {
    /// Parses a host pattern such as `"fcm.googleapis.com"` or `"*.push.apple.com"`.
    pub fn parse(raw: &str) -> Result<Self, PushRuleError> {
        if raw.is_empty() || !raw.is_ascii() {
            return Err(PushRuleError::InvalidRule(
                "host pattern must be non-empty ASCII".into(),
            ));
        }
        if raw.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(PushRuleError::InvalidRule(
                "host pattern must not contain whitespace or control chars".into(),
            ));
        }
        if let Some(suffix_raw) = raw.strip_prefix("*.") {
            if suffix_raw.contains('*') {
                return Err(PushRuleError::InvalidRule(
                    "wildcard allowed only as single leading '*.'".into(),
                ));
            }
            let suffix = normalize_and_validate_dns_host(suffix_raw)?;
            if suffix.split('.').count() < 2 {
                return Err(PushRuleError::InvalidRule(
                    "wildcard suffix must contain at least two DNS labels".into(),
                ));
            }
            Ok(Self::WildcardSubdomain(suffix))
        } else {
            if raw.contains('*') {
                return Err(PushRuleError::InvalidRule(
                    "wildcard allowed only as single leading '*.'".into(),
                ));
            }
            let exact = normalize_and_validate_dns_host(raw)?;
            Ok(Self::Exact(exact))
        }
    }

    pub fn as_pattern_string(&self) -> String {
        match self {
            Self::Exact(h) => h.clone(),
            Self::WildcardSubdomain(suffix) => format!("*.{suffix}"),
        }
    }

    /// Matches a pre-validated lowercase ASCII DNS hostname in linear time.
    pub fn matches_host(&self, host_lower: &str) -> bool {
        match self {
            Self::Exact(exact) => host_lower == exact,
            Self::WildcardSubdomain(suffix) => {
                let min_len = suffix.len().saturating_add(2);
                if host_lower.len() < min_len || !host_lower.ends_with(suffix.as_str()) {
                    return false;
                }
                let split_idx = host_lower.len() - suffix.len();
                let prefix_with_dot = &host_lower[..split_idx];
                let Some(prefix) = prefix_with_dot.strip_suffix('.') else {
                    return false;
                };
                !prefix.is_empty() && prefix.split('.').all(is_valid_dns_label)
            }
        }
    }
}

/// Linear-time allowlist rule constraining push delivery target host, optional path prefix, and
/// optional HTTPS port.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PushTargetRule {
    host: PushHostPattern,
    path_prefix: Option<String>,
    port: Option<NonZeroU16>,
}

impl PushTargetRule {
    pub fn new(
        host_pattern: &str,
        path_prefix: Option<&str>,
        port: Option<u16>,
    ) -> Result<Self, PushRuleError> {
        let host = PushHostPattern::parse(host_pattern)?;
        let path_prefix = match path_prefix {
            None => None,
            Some(raw) => Some(normalize_rule_path_prefix(raw)?),
        };
        let port = match port {
            None => None,
            Some(0) => {
                return Err(PushRuleError::InvalidRule("port must be non-zero".into()));
            }
            Some(p) => NonZeroU16::new(p),
        };
        Ok(Self {
            host,
            path_prefix,
            port,
        })
    }

    /// Parses a human-readable target rule spec of the form `host[:port][/path[*]]`
    /// (for example `"fcm.googleapis.com"`, `"*.push.apple.com"`, `"ntfy.example.com/up*"`,
    /// or `"push.example.org:8443/up"`).
    pub fn parse(raw: &str) -> Result<Self, PushRuleError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || !trimmed.is_ascii() {
            return Err(PushRuleError::InvalidRule(
                "push target rule must be non-empty ASCII".into(),
            ));
        }
        if trimmed
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#' | b'\\' | b'@'))
        {
            return Err(PushRuleError::InvalidRule(
                "push target rule contains disallowed characters".into(),
            ));
        }
        if trimmed.contains("://") {
            return Err(PushRuleError::InvalidRule(
                "push target rule must omit URL scheme (use host[:port][/path])".into(),
            ));
        }
        let (authority, path_prefix) = match trimmed.find('/') {
            Some(idx) => (&trimmed[..idx], Some(&trimmed[idx..])),
            None => (trimmed, None),
        };
        if authority.is_empty() {
            return Err(PushRuleError::InvalidRule(
                "push target rule missing host".into(),
            ));
        }
        let (host_raw, port) = match authority.split_once(':') {
            None => (authority, None),
            Some((h, port_str)) => {
                if port_str.is_empty()
                    || port_str.contains(':')
                    || !port_str.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(PushRuleError::InvalidPort);
                }
                let parsed_port = port_str
                    .parse::<u16>()
                    .map_err(|_| PushRuleError::InvalidPort)?;
                if parsed_port == 0 {
                    return Err(PushRuleError::InvalidPort);
                }
                (h, Some(parsed_port))
            }
        };
        Self::new(host_raw, path_prefix, port)
    }

    /// Formats this rule into its canonical `host[:port][/path]` representation.
    pub fn to_rule_string(&self) -> String {
        let mut out = self.host.as_pattern_string();
        if let Some(p) = self.port
            && p.get() != 443
        {
            out.push(':');
            out.push_str(&p.get().to_string());
        }
        if let Some(ref prefix) = self.path_prefix {
            out.push_str(prefix);
        }
        out
    }

    pub const fn host(&self) -> &PushHostPattern {
        &self.host
    }

    pub fn path_prefix(&self) -> Option<&str> {
        self.path_prefix.as_deref()
    }

    pub const fn port(&self) -> Option<NonZeroU16> {
        self.port
    }

    pub const fn effective_port(&self) -> u16 {
        match self.port {
            Some(p) => p.get(),
            None => 443,
        }
    }

    pub fn matches(&self, host_lower: &str, url_path: &str, port: u16) -> bool {
        if self.effective_port() != port {
            return false;
        }
        if !self.host.matches_host(host_lower) {
            return false;
        }
        if has_disallowed_path_escape(url_path) {
            return false;
        }
        match &self.path_prefix {
            None => true,
            Some(prefix) if prefix == "/" => url_path.starts_with('/'),
            Some(prefix) => {
                if let Some(stem) = prefix.strip_suffix('*') {
                    url_path.starts_with(stem)
                } else {
                    url_path == prefix
                        || (url_path.starts_with(prefix.as_str())
                            && url_path.as_bytes().get(prefix.len()) == Some(&b'/'))
                }
            }
        }
    }
}

impl WireValue for PushTargetRule {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.array(4);
        SchemaVersion.encode(encoder);
        encoder.text(&self.host.as_pattern_string());
        match &self.path_prefix {
            None => encoder.null(),
            Some(prefix) => encoder.text(prefix),
        }
        match self.port {
            None => encoder.unsigned(0),
            Some(p) => encoder.unsigned(u64::from(p.get())),
        }
    }

    fn decode(decoder: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        decoder.array(4)?;
        SchemaVersion::decode(decoder)?;
        let raw_host = decoder.text(MAX_DNS_HOST_BYTES + 2)?;
        let raw_path = decoder.optional_text(MAX_RULE_PATH_PREFIX_BYTES)?;
        let raw_port = decoder.unsigned()?;
        let port = if raw_port == 0 {
            None
        } else {
            let p = u16::try_from(raw_port).map_err(|_| DecodeError::InvalidValue)?;
            Some(p)
        };
        Self::new(&raw_host, raw_path.as_deref(), port).map_err(|_| DecodeError::InvalidValue)
    }
}

/// Default public-mode Web Push endpoint allowlist covering major browser and mobile push vendors.
///
/// Intentionally excludes open public relay hosts such as `ntfy.sh`.
pub fn default_public_push_rules() -> Vec<PushTargetRule> {
    const PATTERNS: [&str; 7] = [
        "web.push.apple.com",
        "*.web.push.apple.com",
        "*.push.apple.com",
        "fcm.googleapis.com",
        "updates.push.services.mozilla.com",
        "*.push.services.mozilla.com",
        "*.notify.windows.com",
    ];
    let mut rules = Vec::with_capacity(PATTERNS.len());
    for pattern in PATTERNS {
        if let Ok(rule) = PushTargetRule::new(pattern, None, None) {
            rules.push(rule);
        }
    }
    rules
}

/// Canonical validated push target URL returned by [`validate_push_target_url`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidatedPushUrl {
    url: Url,
    host: String,
    port: NonZeroU16,
    origin: String,
}

impl ValidatedPushUrl {
    pub const fn url(&self) -> &Url {
        &self.url
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub const fn port(&self) -> NonZeroU16 {
        self.port
    }

    /// RFC 8292 VAPID `aud` claim (`https://<host>` or `https://<host>:<non-default-port>`).
    pub fn origin(&self) -> &str {
        &self.origin
    }
}

fn normalize_rule_path_prefix(raw: &str) -> Result<String, PushRuleError> {
    if raw.is_empty() || raw.len() > MAX_RULE_PATH_PREFIX_BYTES || !raw.is_ascii() {
        return Err(PushRuleError::InvalidRule(
            "path prefix must be non-empty bounded ASCII".into(),
        ));
    }
    if !raw.starts_with('/') {
        return Err(PushRuleError::InvalidRule(
            "path prefix must start with '/'".into(),
        ));
    }
    if raw
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#' | b'\\'))
        || raw.contains("..")
        || raw.contains("//")
    {
        return Err(PushRuleError::InvalidRule(
            "path prefix contains disallowed characters or traversal".into(),
        ));
    }
    let (body, trailing_star) = match raw.strip_suffix('*') {
        Some(stem) => (stem, true),
        None => (raw, false),
    };
    if body.contains('*') {
        return Err(PushRuleError::InvalidRule(
            "wildcard '*' is only allowed as a single trailing suffix in path prefix".into(),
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
    // Reject all-numeric last label (e.g. `foo.1234` or decimal IP variants).
    if let Some(last_label) = host_lower.rsplit('.').next()
        && !last_label.is_empty()
        && last_label.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    false
}

fn normalize_and_validate_dns_host(raw: &str) -> Result<String, PushRuleError> {
    if raw.is_empty() || raw.len() > MAX_DNS_HOST_BYTES || !raw.is_ascii() {
        return Err(PushRuleError::InvalidHost);
    }
    if raw.ends_with('.') {
        return Err(PushRuleError::TrailingDotForbidden);
    }
    if raw.starts_with('.') || raw.contains("..") {
        return Err(PushRuleError::InvalidHost);
    }
    let lower = raw.to_ascii_lowercase();
    if is_ip_like_host(&lower) {
        return Err(PushRuleError::IpLiteralForbidden);
    }
    if !lower.split('.').all(is_valid_dns_label) {
        return Err(PushRuleError::InvalidHost);
    }
    Ok(lower)
}

/// Returns `true` for reserved local/internal hostnames forbidden unless private LAN targets are
/// explicitly permitted in `PushAgentMode::Private`.
pub fn is_reserved_local_host(host_lower: &str) -> bool {
    host_lower == "localhost"
        || host_lower.ends_with(".localhost")
        || host_lower == "local"
        || host_lower.ends_with(".local")
        || host_lower == "internal"
        || host_lower.ends_with(".internal")
        || host_lower == "home.arpa"
        || host_lower.ends_with(".home.arpa")
}

/// Detects percent-encoded dot/slash/backslash path traversal sequences (`%2e`, `%2f`, `%5c`,
/// case-insensitive) and literal dot-segments (`/.`, `/..`) that could escape a `path_prefix`
/// constraint behind reverse proxies.
pub fn has_disallowed_path_escape(path: &str) -> bool {
    let bytes = path.as_bytes();
    let mut i = 0usize;
    while i + 2 < bytes.len() {
        if bytes[i] == b'%' {
            let h1 = bytes[i + 1].to_ascii_lowercase();
            let h2 = bytes[i + 2].to_ascii_lowercase();
            if matches!((h1, h2), (b'2', b'e' | b'f') | (b'5', b'c')) {
                return true;
            }
        }
        i += 1;
    }
    for seg in path.split('/') {
        if seg == "." || seg == ".." {
            return true;
        }
    }
    false
}

/// Validates basic structural safety of a push target endpoint URL independent of policy rules
/// (used at wire decode boundaries before policy matching).
pub fn validate_push_url_syntax(raw: &str) -> Result<(Url, String, NonZeroU16), PushRuleError> {
    if raw.is_empty() {
        return Err(PushRuleError::InvalidScheme);
    }
    if raw.len() > MAX_PUSH_ENDPOINT_URL_BYTES {
        return Err(PushRuleError::UrlTooLong);
    }
    if !raw.is_ascii() || raw.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return Err(PushRuleError::DisallowedCharacters);
    }
    if raw.contains('#') {
        return Err(PushRuleError::FragmentForbidden);
    }
    let rest = raw
        .get(..8)
        .filter(|prefix| prefix.eq_ignore_ascii_case("https://"))
        .map(|_| &raw[8..])
        .ok_or(PushRuleError::InvalidScheme)?;

    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() {
        return Err(PushRuleError::InvalidHost);
    }
    if authority.contains('@') {
        return Err(PushRuleError::CredentialsForbidden);
    }
    if authority.contains('[') || authority.contains(']') {
        return Err(PushRuleError::IpLiteralForbidden);
    }

    let (raw_host, port_u16) = match authority.split_once(':') {
        None => (authority, 443u16),
        Some((h, port_str)) => {
            if port_str.is_empty()
                || port_str.contains(':')
                || !port_str.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(PushRuleError::InvalidPort);
            }
            let parsed_port = port_str
                .parse::<u16>()
                .map_err(|_| PushRuleError::InvalidPort)?;
            if parsed_port == 0 {
                return Err(PushRuleError::InvalidPort);
            }
            (h, parsed_port)
        }
    };

    let raw_path_and_query = &rest[authority_end..];
    let raw_path = raw_path_and_query
        .split('?')
        .next()
        .unwrap_or(raw_path_and_query);
    if has_disallowed_path_escape(raw_path) {
        return Err(PushRuleError::DisallowedCharacters);
    }

    let host_lower = normalize_and_validate_dns_host(raw_host)?;
    let port = NonZeroU16::new(port_u16).ok_or(PushRuleError::InvalidPort)?;

    let parsed = Url::parse(raw).map_err(|_| PushRuleError::InvalidHost)?;
    if parsed.scheme() != "https" {
        return Err(PushRuleError::InvalidScheme);
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(PushRuleError::CredentialsForbidden);
    }
    if parsed.fragment().is_some() {
        return Err(PushRuleError::FragmentForbidden);
    }
    if has_disallowed_path_escape(parsed.path()) {
        return Err(PushRuleError::DisallowedCharacters);
    }
    if parsed.host_str() != Some(host_lower.as_str()) {
        return Err(PushRuleError::InvalidHost);
    }
    if parsed.port_or_known_default() != Some(port.get()) {
        return Err(PushRuleError::InvalidPort);
    }
    Ok((parsed, host_lower, port))
}

/// Strictly validates a candidate Web Push / UnifiedPush endpoint URL against the active
/// `PushAgentMode`, allowed rule set, and private-LAN policy.
pub fn validate_push_target_url(
    raw: &str,
    mode: PushAgentMode,
    allowed_rules: &[PushTargetRule],
    allow_private_lan_targets: bool,
) -> Result<ValidatedPushUrl, PushRuleError> {
    if mode == PushAgentMode::Off {
        return Err(PushRuleError::AgentDisabled);
    }
    let (url, host_lower, port) = validate_push_url_syntax(raw)?;

    if mode == PushAgentMode::Public && port.get() != 443 {
        return Err(PushRuleError::NonDefaultPortInPublicMode);
    }

    let effective_private_lan = mode == PushAgentMode::Private && allow_private_lan_targets;
    if is_reserved_local_host(&host_lower) && !effective_private_lan {
        return Err(PushRuleError::ReservedLocalHost);
    }

    let url_path = url.path();
    let matched = allowed_rules
        .iter()
        .any(|rule| rule.matches(&host_lower, url_path, port.get()));
    if !matched {
        return Err(PushRuleError::TargetNotAllowed);
    }

    let origin = if port.get() == 443 {
        format!("https://{host_lower}")
    } else {
        format!("https://{host_lower}:{port}")
    };

    Ok(ValidatedPushUrl {
        url,
        host: host_lower,
        port,
        origin,
    })
}
