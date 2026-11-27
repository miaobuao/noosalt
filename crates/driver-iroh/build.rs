#![allow(
    clippy::print_stdout,
    reason = "Cargo build script emits cargo:: directives on stdout"
)]

use std::collections::BTreeSet;
use std::env;

const ENV_CUSTOM_IROH_RELAY_URLS: &str = "CUSTOM_IROH_RELAY_URLS";
const ENV_CUSTOM_IROH_RELAY_INCLUDE_DEFAULT: &str = "CUSTOM_IROH_RELAY_INCLUDE_DEFAULT";
const ENV_CUSTOM_IROH_RELAY_AUTH_TOKEN: &str = "CUSTOM_IROH_RELAY_AUTH_TOKEN";

/// Number of built-in production relays shipped in `iroh::RelayMode::Default`.
const DEFAULT_RELAY_COUNT: usize = 4;
/// Native QAD probe upper bound in `iroh` (`net_report::MAX_RELAYS`).
const IROH_QAD_MAX_RELAYS: usize = 5;

fn main() {
    println!("cargo::rerun-if-env-changed={ENV_CUSTOM_IROH_RELAY_URLS}");
    println!("cargo::rerun-if-env-changed={ENV_CUSTOM_IROH_RELAY_INCLUDE_DEFAULT}");
    println!("cargo::rerun-if-env-changed={ENV_CUSTOM_IROH_RELAY_AUTH_TOKEN}");

    let include_default =
        parse_include_default(env::var(ENV_CUSTOM_IROH_RELAY_INCLUDE_DEFAULT).ok());
    let custom_urls = parse_custom_urls(env::var(ENV_CUSTOM_IROH_RELAY_URLS).ok());
    let auth_token = parse_auth_token(env::var(ENV_CUSTOM_IROH_RELAY_AUTH_TOKEN).ok());

    if !include_default && custom_urls.is_empty() {
        panic!(
            "{ENV_CUSTOM_IROH_RELAY_INCLUDE_DEFAULT}=false requires at least one valid URL in {ENV_CUSTOM_IROH_RELAY_URLS}"
        );
    }

    if auth_token.is_some() && custom_urls.is_empty() {
        panic!(
            "{ENV_CUSTOM_IROH_RELAY_AUTH_TOKEN} is set, but {ENV_CUSTOM_IROH_RELAY_URLS} is empty"
        );
    }

    let total_relays = custom_urls.len()
        + if include_default {
            DEFAULT_RELAY_COUNT
        } else {
            0
        };
    if total_relays > IROH_QAD_MAX_RELAYS {
        println!(
            "cargo::warning=driver-iroh: configured {total_relays} total relays ({} custom + {} default), which exceeds iroh's native QAD probe cap of {IROH_QAD_MAX_RELAYS}; relays sorted later by URL may be skipped by native QAD probes",
            custom_urls.len(),
            if include_default {
                DEFAULT_RELAY_COUNT
            } else {
                0
            }
        );
    }
}

fn parse_include_default(raw: Option<String>) -> bool {
    let Some(val) = raw else {
        return true;
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return true;
    }
    match trimmed.to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => true,
        "0" | "false" | "no" => false,
        other => panic!(
            "invalid {ENV_CUSTOM_IROH_RELAY_INCLUDE_DEFAULT} value '{other}'; expected one of: true, false, 1, 0, yes, no"
        ),
    }
}

fn parse_auth_token(raw: Option<String>) -> Option<String> {
    let val = raw?;
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.chars().any(|c| c.is_whitespace() || c.is_control()) {
        panic!(
            "{ENV_CUSTOM_IROH_RELAY_AUTH_TOKEN} must not contain whitespace or control characters"
        );
    }
    Some(trimmed.to_owned())
}

fn parse_custom_urls(raw: Option<String>) -> Vec<String> {
    let Some(val) = raw else {
        return Vec::new();
    };
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }

    let mut seen = BTreeSet::new();
    let mut urls = Vec::new();
    for (idx, part) in trimmed.split(',').enumerate() {
        let entry = part.trim();
        if entry.is_empty() {
            panic!("{ENV_CUSTOM_IROH_RELAY_URLS} contains an empty entry at position {idx}");
        }
        validate_relay_url(entry, idx);
        if seen.insert(entry.to_owned()) {
            urls.push(entry.to_owned());
        }
    }
    urls
}

fn validate_relay_url(entry: &str, idx: usize) {
    if entry.chars().any(|c| c.is_whitespace() || c.is_control()) {
        panic!(
            "{ENV_CUSTOM_IROH_RELAY_URLS}[{idx}] ('{entry}') must not contain whitespace or control characters"
        );
    }
    let rest = entry
        .strip_prefix("https://")
        .or_else(|| entry.strip_prefix("http://"))
        .unwrap_or_else(|| {
            panic!(
                "{ENV_CUSTOM_IROH_RELAY_URLS}[{idx}] ('{entry}') must start with 'https://' or 'http://'"
            )
        });
    if rest.contains('?') || rest.contains('#') {
        panic!(
            "{ENV_CUSTOM_IROH_RELAY_URLS}[{idx}] ('{entry}') must not contain query or fragment components"
        );
    }
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        panic!("{ENV_CUSTOM_IROH_RELAY_URLS}[{idx}] ('{entry}') is missing a host");
    }
    if authority.contains('@') {
        panic!("{ENV_CUSTOM_IROH_RELAY_URLS}[{idx}] ('{entry}') must not contain userinfo ('@')");
    }

    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((host, after_close)) = after_open.split_once(']') else {
            panic!("{ENV_CUSTOM_IROH_RELAY_URLS}[{idx}] ('{entry}') has unterminated IPv6 host");
        };
        if host.is_empty() {
            panic!("{ENV_CUSTOM_IROH_RELAY_URLS}[{idx}] ('{entry}') has empty IPv6 host");
        }
        if !after_close.is_empty() {
            let Some(port_str) = after_close.strip_prefix(':') else {
                panic!(
                    "{ENV_CUSTOM_IROH_RELAY_URLS}[{idx}] ('{entry}') has invalid host/port syntax"
                );
            };
            validate_port(port_str, entry, idx);
        }
    } else if let Some((host, port_str)) = authority.split_once(':') {
        if host.is_empty() {
            panic!("{ENV_CUSTOM_IROH_RELAY_URLS}[{idx}] ('{entry}') is missing a host");
        }
        validate_port(port_str, entry, idx);
    }
}

fn validate_port(port_str: &str, entry: &str, idx: usize) {
    match port_str.parse::<u16>() {
        Ok(port) if port > 0 => {}
        _ => {
            panic!("{ENV_CUSTOM_IROH_RELAY_URLS}[{idx}] ('{entry}') has invalid port '{port_str}'")
        }
    }
}
