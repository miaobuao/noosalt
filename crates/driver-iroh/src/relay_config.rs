use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;

use iroh::{RelayConfig, RelayMap, RelayMode, RelayUrl};
use node_substrate::hal::HalError;
use zeroize::Zeroizing;

/// Compile-time environment variable listing comma-separated custom iroh relay URLs
/// (e.g. `https://iroh-relay.example.com:8443`).
pub const ENV_CUSTOM_IROH_RELAY_URLS: &str = "CUSTOM_IROH_RELAY_URLS";

/// Compile-time environment variable controlling whether iroh's official default
/// relays are merged alongside custom relays for latency-based selection & fallback
/// (default: `true`).
pub const ENV_CUSTOM_IROH_RELAY_INCLUDE_DEFAULT: &str = "CUSTOM_IROH_RELAY_INCLUDE_DEFAULT";

/// Optional compile-time auth token applied strictly to custom relays (never sent
/// to official default relays).
pub const ENV_CUSTOM_IROH_RELAY_AUTH_TOKEN: &str = "CUSTOM_IROH_RELAY_AUTH_TOKEN";

/// Zeroized-on-drop, redacted-in-Debug relay authorization token.
#[derive(Clone, Eq, PartialEq)]
pub struct RelayAuthToken(Zeroizing<String>);

impl RelayAuthToken {
    /// Validates and wraps a relay authorization token.
    pub fn try_new(raw: impl Into<String>) -> Result<Self, HalError> {
        let token = raw.into();
        let trimmed = token.trim();
        if trimmed.is_empty() {
            return Err(HalError::Net("relay auth token must not be empty".into()));
        }
        if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(HalError::Net(
                "relay auth token must not contain whitespace or control characters".into(),
            ));
        }
        Ok(Self(Zeroizing::new(trimmed.to_owned())))
    }

    pub fn expose_secret(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for RelayAuthToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

/// Validated custom relay configuration guaranteeing at least one custom relay URL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CustomRelayPolicy {
    custom_urls: Vec<RelayUrl>,
    include_default: bool,
    custom_auth_token: Option<RelayAuthToken>,
}

impl CustomRelayPolicy {
    /// Constructs a validated custom relay policy.
    ///
    /// Guarantees `custom_urls` is non-empty (deduplicated in input order) and that
    /// `custom_auth_token`, if present, is only attached to custom relays.
    pub fn new(
        custom_urls: Vec<RelayUrl>,
        include_default: bool,
        custom_auth_token: Option<RelayAuthToken>,
    ) -> Result<Self, HalError> {
        let mut seen = BTreeSet::new();
        let mut deduped = Vec::new();
        for url in custom_urls {
            if seen.insert(url.clone()) {
                deduped.push(url);
            }
        }
        if deduped.is_empty() {
            return Err(HalError::Net(
                "custom relay policy requires at least one relay URL".into(),
            ));
        }
        if custom_auth_token.is_some() && deduped.iter().any(|u| u.scheme() != "https") {
            return Err(HalError::Net(format!(
                "{ENV_CUSTOM_IROH_RELAY_AUTH_TOKEN} requires https:// URLs in {ENV_CUSTOM_IROH_RELAY_URLS}"
            )));
        }
        Ok(Self {
            custom_urls: deduped,
            include_default,
            custom_auth_token,
        })
    }

    pub fn custom_urls(&self) -> &[RelayUrl] {
        &self.custom_urls
    }

    pub fn include_default(&self) -> bool {
        self.include_default
    }

    pub fn has_custom_auth_token(&self) -> bool {
        self.custom_auth_token.is_some()
    }

    /// Converts this policy into an iroh [`RelayMode::Custom`] map using iroh's native
    /// latency-based `RelayMap` selection.
    pub fn to_iroh_relay_mode(&self) -> RelayMode {
        let map = if self.include_default {
            RelayMode::Default.relay_map()
        } else {
            RelayMap::empty()
        };
        for url in &self.custom_urls {
            let mut cfg = RelayConfig::from(url.clone());
            if let Some(ref token) = self.custom_auth_token {
                cfg = cfg.with_auth_token(token.expose_secret());
            }
            map.insert(url.clone(), Arc::new(cfg));
        }
        RelayMode::Custom(map)
    }
}

/// Relay selection policy for relay-enabled [`super::IrohDriverConfig`] endpoints.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum RelayPolicy {
    /// Resolve from compile-time `CUSTOM_IROH_RELAY_URLS` /
    /// `CUSTOM_IROH_RELAY_INCLUDE_DEFAULT` / `CUSTOM_IROH_RELAY_AUTH_TOKEN`
    /// environment variables (defaulting to iroh's built-in relay map when unset).
    #[default]
    CompileEnv,
    /// Use iroh's built-in default relay map (`presets::N0`), ignoring compile-time env vars.
    PresetDefault,
    /// Merge validated custom relays with optional official default relays using iroh's
    /// native latency-based `RelayMap` selection.
    Custom(CustomRelayPolicy),
}

impl RelayPolicy {
    /// Resolves the compile-time injected relay policy.
    pub fn from_compile_env() -> Result<Self, HalError> {
        Self::from_env_spec(
            option_env!("CUSTOM_IROH_RELAY_URLS"),
            option_env!("CUSTOM_IROH_RELAY_INCLUDE_DEFAULT"),
            option_env!("CUSTOM_IROH_RELAY_AUTH_TOKEN"),
        )
    }

    /// Pure parser for relay environment configuration strings.
    pub fn from_env_spec(
        urls_raw: Option<&str>,
        include_default_raw: Option<&str>,
        auth_token_raw: Option<&str>,
    ) -> Result<Self, HalError> {
        let include_default = parse_include_default(include_default_raw)?;
        let custom_urls = parse_custom_urls(urls_raw)?;
        let custom_auth_token = parse_auth_token(auth_token_raw)?;

        if custom_urls.is_empty() {
            if !include_default {
                return Err(HalError::Net(format!(
                    "{ENV_CUSTOM_IROH_RELAY_INCLUDE_DEFAULT}=false requires at least one URL in {ENV_CUSTOM_IROH_RELAY_URLS}"
                )));
            }
            if custom_auth_token.is_some() {
                return Err(HalError::Net(format!(
                    "{ENV_CUSTOM_IROH_RELAY_AUTH_TOKEN} requires at least one URL in {ENV_CUSTOM_IROH_RELAY_URLS}"
                )));
            }
            return Ok(Self::PresetDefault);
        }

        Ok(Self::Custom(CustomRelayPolicy::new(
            custom_urls,
            include_default,
            custom_auth_token,
        )?))
    }

    /// Resolves this policy into an optional [`RelayMode`] override for `Endpoint::builder(presets::N0)`.
    ///
    /// Returns `Ok(None)` when `presets::N0`'s built-in default relay mode should remain unchanged.
    pub fn resolve_iroh_relay_mode(&self) -> Result<Option<RelayMode>, HalError> {
        match self {
            Self::CompileEnv => Self::from_compile_env()?.resolve_iroh_relay_mode(),
            Self::PresetDefault => Ok(None),
            Self::Custom(custom) => Ok(Some(custom.to_iroh_relay_mode())),
        }
    }
}

fn parse_include_default(raw: Option<&str>) -> Result<bool, HalError> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(true);
    };
    match val.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" => Ok(false),
        other => Err(HalError::Net(format!(
            "invalid {ENV_CUSTOM_IROH_RELAY_INCLUDE_DEFAULT} value '{other}'"
        ))),
    }
}

fn parse_auth_token(raw: Option<&str>) -> Result<Option<RelayAuthToken>, HalError> {
    let Some(val) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    RelayAuthToken::try_new(val).map(Some)
}

fn parse_custom_urls(raw: Option<&str>) -> Result<Vec<RelayUrl>, HalError> {
    let Some(trimmed) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(Vec::new());
    };
    let mut urls = Vec::new();
    for (idx, part) in trimmed.split(',').enumerate() {
        let entry = part.trim();
        if entry.is_empty() {
            return Err(HalError::Net(format!(
                "{ENV_CUSTOM_IROH_RELAY_URLS} contains an empty entry at position {idx}"
            )));
        }
        if entry.contains('?') || entry.contains('#') {
            return Err(HalError::Net(format!(
                "{ENV_CUSTOM_IROH_RELAY_URLS}[{idx}] must not contain query or fragment components"
            )));
        }
        let url: RelayUrl = entry
            .parse()
            .map_err(|e| HalError::Net(format!("invalid relay url '{entry}': {e}")))?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err(HalError::Net(format!(
                "invalid relay url scheme '{}': expected http or https",
                url.scheme()
            )));
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err(HalError::Net(format!(
                "invalid relay url '{entry}': userinfo is not allowed"
            )));
        }
        urls.push(url);
    }
    Ok(urls)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_env_selects_preset_default() {
        let policy = RelayPolicy::from_env_spec(None, None, None).expect("empty env");
        assert_eq!(policy, RelayPolicy::PresetDefault);
        assert_eq!(policy.resolve_iroh_relay_mode().expect("resolve"), None);

        let blank = RelayPolicy::from_env_spec(Some("   "), Some(""), Some("  ")).expect("blank");
        assert_eq!(blank, RelayPolicy::PresetDefault);
    }

    #[test]
    fn custom_relay_merges_with_official_defaults_and_scopes_auth_token() {
        let policy = RelayPolicy::from_env_spec(
            Some("https://relay.example.com, https://relay.example.com"),
            None,
            Some("secret-token-123"),
        )
        .expect("custom with defaults");

        // Debug must redact the auth token.
        let debug_out = format!("{policy:?}");
        assert!(debug_out.contains("<redacted>"));
        assert!(!debug_out.contains("secret-token-123"));

        let RelayMode::Custom(map) = policy
            .resolve_iroh_relay_mode()
            .expect("resolve")
            .expect("custom mode")
        else {
            panic!("expected RelayMode::Custom");
        };

        let custom_url: RelayUrl = "https://relay.example.com".parse().expect("url");
        let default_urls: Vec<RelayUrl> = RelayMode::Default.relay_map().urls();

        // Total = 1 custom + all official default relays (4 -> 5 total).
        assert_eq!(map.len(), default_urls.len() + 1);
        assert_eq!(
            map.get(&custom_url)
                .expect("custom entry")
                .auth_token
                .as_deref(),
            Some("secret-token-123")
        );
        // Official default relays must NEVER receive the custom relay's auth token.
        for official in default_urls {
            let entry = map.get(&official).expect("official fallback entry");
            assert_eq!(
                entry.auth_token, None,
                "official relay {official} must not receive custom auth token"
            );
        }
    }

    #[test]
    fn custom_relay_only_when_include_default_is_false() {
        let policy = RelayPolicy::from_env_spec(
            Some("https://relay-a.example.com,https://relay-b.example.com:8443"),
            Some("false"),
            None,
        )
        .expect("custom only");

        let RelayMode::Custom(map) = policy
            .resolve_iroh_relay_mode()
            .expect("resolve")
            .expect("custom mode")
        else {
            panic!("expected RelayMode::Custom");
        };
        assert_eq!(map.len(), 2);
        let a: RelayUrl = "https://relay-a.example.com".parse().expect("a");
        let b: RelayUrl = "https://relay-b.example.com:8443".parse().expect("b");
        assert!(map.contains(&a));
        assert!(map.contains(&b));
    }

    #[test]
    fn rejects_invalid_combinations_and_urls() {
        // Cannot disable default relays with no custom URLs.
        assert!(RelayPolicy::from_env_spec(None, Some("false"), None).is_err());
        // Cannot supply auth token with no custom URLs.
        assert!(RelayPolicy::from_env_spec(None, None, Some("tok")).is_err());
        // Invalid boolean.
        assert!(RelayPolicy::from_env_spec(None, Some("maybe"), None).is_err());
        // Empty entry from stray comma.
        assert!(
            RelayPolicy::from_env_spec(Some("https://relay.example.com,"), None, None).is_err()
        );
        // Invalid scheme.
        assert!(RelayPolicy::from_env_spec(Some("ftp://relay.example.com"), None, None).is_err());
        // Query or fragment forbidden.
        assert!(
            RelayPolicy::from_env_spec(Some("https://relay.example.com/?x=1"), None, None).is_err()
        );
        assert!(
            RelayPolicy::from_env_spec(Some("https://relay.example.com/#frag"), None, None)
                .is_err()
        );
        // Userinfo forbidden.
        assert!(
            RelayPolicy::from_env_spec(Some("https://user:pass@relay.example.com"), None, None)
                .is_err()
        );
        // Whitespace in auth token forbidden.
        assert!(
            RelayPolicy::from_env_spec(Some("https://relay.example.com"), None, Some("bad token"))
                .is_err()
        );
        // Plaintext HTTP relay URLs with auth tokens forbidden.
        assert!(
            RelayPolicy::from_env_spec(Some("http://relay.example.com"), None, Some("secret"))
                .is_err()
        );
    }
}
