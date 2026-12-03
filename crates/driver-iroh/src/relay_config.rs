use std::collections::BTreeSet;
use std::sync::Arc;

use iroh::{RelayConfig, RelayMap, RelayMode, RelayUrl};
use node_substrate::hal::HalError;

/// Environment variable listing comma-separated custom iroh relay URLs
/// (e.g. `https://iroh-relay.example.com:8443`). Checked at runtime on native
/// targets, with optional compile-time fallback defaults.
pub const ENV_CUSTOM_IROH_RELAY_URLS: &str = "CUSTOM_IROH_RELAY_URLS";

/// Environment variable controlling whether iroh's official default relays are
/// merged alongside custom relays for latency-based selection & fallback
/// (default: `true`).
pub const ENV_CUSTOM_IROH_RELAY_INCLUDE_DEFAULT: &str = "CUSTOM_IROH_RELAY_INCLUDE_DEFAULT";

/// Validated custom relay configuration guaranteeing at least one custom relay URL.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CustomRelayPolicy {
    custom_urls: Vec<RelayUrl>,
    include_default: bool,
}

impl CustomRelayPolicy {
    /// Constructs a validated custom relay policy.
    ///
    /// Guarantees `custom_urls` is non-empty (deduplicated in input order).
    pub fn new(custom_urls: Vec<RelayUrl>, include_default: bool) -> Result<Self, HalError> {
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
        Ok(Self {
            custom_urls: deduped,
            include_default,
        })
    }

    pub fn custom_urls(&self) -> &[RelayUrl] {
        &self.custom_urls
    }

    pub fn include_default(&self) -> bool {
        self.include_default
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
            let cfg = RelayConfig::from(url.clone());
            map.insert(url.clone(), Arc::new(cfg));
        }
        RelayMode::Custom(map)
    }
}

/// Relay selection policy for relay-enabled [`super::IrohDriverConfig`] endpoints.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum RelayPolicy {
    /// Resolve from runtime `CUSTOM_IROH_RELAY_URLS` /
    /// `CUSTOM_IROH_RELAY_INCLUDE_DEFAULT` environment variables on native targets
    /// (falling back to compile-time env defaults, then iroh's built-in relay map).
    #[default]
    RuntimeEnv,
    /// Use iroh's built-in default relay map (`presets::N0`), ignoring env overrides.
    PresetDefault,
    /// Merge validated custom relays with optional official default relays using iroh's
    /// native latency-based `RelayMap` selection.
    Custom(CustomRelayPolicy),
    /// Disable all relays and official discovery (direct/LAN-only on native targets).
    Disabled,
}

impl RelayPolicy {
    /// Builds a policy from persisted client network settings plus optional verified manifest relays.
    pub fn from_user_settings(
        use_official_relays: bool,
        custom_urls_raw: &[String],
        manifest_relays: &[RelayUrl],
    ) -> Result<Self, HalError> {
        let mut combined = Vec::new();
        for raw in custom_urls_raw {
            combined.push(parse_single_relay_url(raw)?);
        }
        for url in manifest_relays {
            combined.push(url.clone());
        }
        if combined.is_empty() {
            return Ok(if use_official_relays {
                Self::PresetDefault
            } else {
                Self::Disabled
            });
        }
        Ok(Self::Custom(CustomRelayPolicy::new(
            combined,
            use_official_relays,
        )?))
    }

    /// Returns whether official infrastructure (`presets::N0` relays + Pkarr/DNS discovery)
    /// is permitted under this policy.
    pub fn include_default_infrastructure(&self) -> Result<bool, HalError> {
        match self {
            Self::RuntimeEnv => Self::from_runtime_env()?.include_default_infrastructure(),
            Self::PresetDefault => Ok(true),
            Self::Custom(custom) => Ok(custom.include_default()),
            Self::Disabled => Ok(false),
        }
    }

    /// Resolves the concrete set of relay URLs active at endpoint bind time.
    pub fn resolved_relay_urls(&self) -> Result<Vec<RelayUrl>, HalError> {
        match self.resolve_iroh_relay_mode()? {
            None | Some(RelayMode::Default) => Ok(RelayMode::Default.relay_map().urls()),
            Some(RelayMode::Staging) => Ok(RelayMode::Staging.relay_map().urls()),
            Some(RelayMode::Disabled) => Ok(Vec::new()),
            Some(RelayMode::Custom(map)) => Ok(map.urls()),
        }
    }
    /// Resolves the runtime (native) or compile-time (WASM / fallback) relay policy.
    pub fn from_runtime_env() -> Result<Self, HalError> {
        #[cfg(not(target_arch = "wasm32"))]
        let runtime_urls = std::env::var(ENV_CUSTOM_IROH_RELAY_URLS).ok();
        #[cfg(target_arch = "wasm32")]
        let runtime_urls: Option<String> = None;

        #[cfg(not(target_arch = "wasm32"))]
        let runtime_include = std::env::var(ENV_CUSTOM_IROH_RELAY_INCLUDE_DEFAULT).ok();
        #[cfg(target_arch = "wasm32")]
        let runtime_include: Option<String> = None;

        let urls_ref = runtime_urls
            .as_deref()
            .or(option_env!("CUSTOM_IROH_RELAY_URLS"));
        let include_ref = runtime_include
            .as_deref()
            .or(option_env!("CUSTOM_IROH_RELAY_INCLUDE_DEFAULT"));
        Self::from_env_spec(urls_ref, include_ref)
    }

    /// Pure parser for relay configuration strings.
    pub fn from_env_spec(
        urls_raw: Option<&str>,
        include_default_raw: Option<&str>,
    ) -> Result<Self, HalError> {
        let include_default = parse_include_default(include_default_raw)?;
        let custom_urls = parse_custom_urls(urls_raw)?;

        if custom_urls.is_empty() {
            if !include_default {
                return Err(HalError::Net(format!(
                    "{ENV_CUSTOM_IROH_RELAY_INCLUDE_DEFAULT}=false requires at least one URL in {ENV_CUSTOM_IROH_RELAY_URLS}"
                )));
            }
            return Ok(Self::PresetDefault);
        }

        Ok(Self::Custom(CustomRelayPolicy::new(
            custom_urls,
            include_default,
        )?))
    }

    /// Resolves this policy into an optional [`RelayMode`] override for `Endpoint::builder(presets::N0)`.
    ///
    /// Returns `Ok(None)` when `presets::N0`'s built-in default relay mode should remain unchanged.
    pub fn resolve_iroh_relay_mode(&self) -> Result<Option<RelayMode>, HalError> {
        match self {
            Self::RuntimeEnv => Self::from_runtime_env()?.resolve_iroh_relay_mode(),
            Self::PresetDefault => Ok(None),
            Self::Custom(custom) => Ok(Some(custom.to_iroh_relay_mode())),
            Self::Disabled => Ok(Some(RelayMode::Disabled)),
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

/// Validates and parses a single `http`/`https` relay URL without userinfo, query, or fragment.
pub fn parse_single_relay_url(raw: &str) -> Result<RelayUrl, HalError> {
    let entry = raw.trim();
    if entry.is_empty() {
        return Err(HalError::Net("relay url must not be empty".into()));
    }
    if entry.contains('?') || entry.contains('#') {
        return Err(HalError::Net(format!(
            "relay url '{entry}' must not contain query or fragment components"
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
    Ok(url)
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
        urls.push(parse_single_relay_url(entry)?);
    }
    Ok(urls)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_env_selects_preset_default() {
        let policy = RelayPolicy::from_env_spec(None, None).expect("empty env");
        assert_eq!(policy, RelayPolicy::PresetDefault);
        assert_eq!(policy.resolve_iroh_relay_mode().expect("resolve"), None);

        let blank = RelayPolicy::from_env_spec(Some("   "), Some("")).expect("blank");
        assert_eq!(blank, RelayPolicy::PresetDefault);
    }

    #[test]
    fn custom_relay_merges_with_official_defaults() {
        let policy = RelayPolicy::from_env_spec(
            Some("https://relay.example.com, https://relay.example.com"),
            None,
        )
        .expect("custom with defaults");

        let RelayMode::Custom(map) = policy
            .resolve_iroh_relay_mode()
            .expect("resolve")
            .expect("custom mode")
        else {
            panic!("expected RelayMode::Custom");
        };

        let custom_url: RelayUrl = "https://relay.example.com".parse().expect("url");
        let default_urls: Vec<RelayUrl> = RelayMode::Default.relay_map().urls();

        assert_eq!(map.len(), default_urls.len() + 1);
        assert!(map.contains(&custom_url));
        for official in default_urls {
            assert!(map.contains(&official));
        }
    }

    #[test]
    fn custom_relay_only_when_include_default_is_false() {
        let policy = RelayPolicy::from_env_spec(
            Some("https://relay-a.example.com,https://relay-b.example.com:8443"),
            Some("false"),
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
        assert!(RelayPolicy::from_env_spec(None, Some("false")).is_err());
        assert!(RelayPolicy::from_env_spec(None, Some("maybe")).is_err());
        assert!(RelayPolicy::from_env_spec(Some("https://relay.example.com,"), None).is_err());
        assert!(RelayPolicy::from_env_spec(Some("ftp://relay.example.com"), None).is_err());
        assert!(RelayPolicy::from_env_spec(Some("https://relay.example.com/?x=1"), None).is_err());
        assert!(RelayPolicy::from_env_spec(Some("https://relay.example.com/#frag"), None).is_err());
        assert!(
            RelayPolicy::from_env_spec(Some("https://user:pass@relay.example.com"), None).is_err()
        );
    }
}
