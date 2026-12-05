#![cfg(not(target_arch = "wasm32"))]

use std::cmp::Ordering;
use std::time::Duration;

use serde::Serialize;
use serde_json::Value;
#[cfg(desktop)]
use serde_json::json;
use tauri::AppHandle;
#[cfg(desktop)]
use tauri::Emitter;
#[cfg(desktop)]
use tauri_plugin_updater::UpdaterExt;
use url::Url;

const MAX_MANIFEST_BYTES: usize = 256 * 1024;
const MAX_CHANGELOG_BYTES: usize = 512 * 1024;
const HTTP_TIMEOUT_SECS: u64 = 12;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResolvedUpdateConfig {
    pub manifest_url: Url,
    pub changelog_url: Url,
    pub release_page_url: Option<String>,
    pub pubkey: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AppUpdateEnvWire {
    pub current_version: String,
    pub platform: &'static str,
    pub update_configured: bool,
    pub auto_install_configured: bool,
    pub release_page_url: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeUpdateCheckWire {
    pub current_version: String,
    pub platform: &'static str,
    pub manifest: Option<Value>,
    pub changelog: Option<Value>,
    pub auto_install_ready: bool,
}

fn current_platform_kind() -> &'static str {
    if cfg!(target_os = "android") {
        "android"
    } else if cfg!(target_os = "ios") {
        "ios"
    } else {
        "desktop"
    }
}

fn allow_loopback_http() -> bool {
    cfg!(any(debug_assertions, test))
}

fn is_loopback_host(url: &Url) -> bool {
    matches!(
        url.host_str(),
        Some("127.0.0.1" | "::1" | "[::1]" | "localhost")
    )
}

fn validate_update_url(raw: &str) -> Result<Url, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 2048
        || trimmed.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("invalid update URL".to_owned());
    }
    let parsed = Url::parse(trimmed).map_err(|e| format!("parse update URL: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("update URL must not contain credentials".to_owned());
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err("update URL must not contain query or fragment".to_owned());
    }
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if allow_loopback_http() && is_loopback_host(&parsed) => Ok(parsed),
        other => Err(format!("disallowed update URL scheme '{other}'")),
    }
}

fn validate_repository_slug(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches('/');
    let (owner, repo) = trimmed.split_once('/')?;
    if owner.is_empty() || repo.is_empty() || repo.contains('/') {
        return None;
    }
    let valid_part = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    if valid_part(owner) && valid_part(repo) {
        Some(format!("{owner}/{repo}"))
    } else {
        None
    }
}

fn build_config_from_values(
    base_url_raw: Option<&str>,
    repo_raw: Option<&str>,
    pubkey_raw: Option<&str>,
) -> Option<ResolvedUpdateConfig> {
    let pubkey = pubkey_raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let repo_slug = repo_raw.and_then(validate_repository_slug);
    let release_page_url = repo_slug
        .as_deref()
        .map(|slug| format!("https://github.com/{slug}/releases/latest"));

    if let Some(raw_base) = base_url_raw.map(str::trim).filter(|s| !s.is_empty()) {
        let base = validate_update_url(raw_base).ok()?;
        let base_str = base.as_str().trim_end_matches('/');
        let manifest_url = validate_update_url(&format!("{base_str}/latest.json")).ok()?;
        let changelog_url = validate_update_url(&format!("{base_str}/changelog.json")).ok()?;
        return Some(ResolvedUpdateConfig {
            manifest_url,
            changelog_url,
            release_page_url,
            pubkey,
        });
    }

    let slug = repo_slug?;
    let manifest_url = validate_update_url(&format!(
        "https://github.com/{slug}/releases/latest/download/latest.json"
    ))
    .ok()?;
    let changelog_url = validate_update_url(&format!(
        "https://github.com/{slug}/releases/latest/download/changelog.json"
    ))
    .ok()?;
    Some(ResolvedUpdateConfig {
        manifest_url,
        changelog_url,
        release_page_url,
        pubkey,
    })
}

fn read_configured_value(
    #[allow(
        unused_variables,
        reason = "runtime override only enabled in debug/test builds"
    )]
    env_key: &str,
    compiled: Option<&'static str>,
) -> Option<String> {
    #[cfg(any(debug_assertions, test))]
    if let Ok(val) = std::env::var(env_key) {
        let trimmed = val.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_owned());
        }
    }
    compiled
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

pub(crate) fn resolve_update_config() -> Option<ResolvedUpdateConfig> {
    let base_url = read_configured_value("APP_UPDATE_BASE_URL", option_env!("APP_UPDATE_BASE_URL"));
    let repo = read_configured_value(
        "APP_UPDATE_REPOSITORY",
        option_env!("APP_UPDATE_REPOSITORY"),
    );
    let pubkey = read_configured_value("APP_UPDATE_PUBKEY", option_env!("APP_UPDATE_PUBKEY"));
    build_config_from_values(base_url.as_deref(), repo.as_deref(), pubkey.as_deref())
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ParsedSemver {
    core: [u128; 3],
    prerelease: Vec<String>,
}

fn parse_semver(raw: &str) -> Option<ParsedSemver> {
    let trimmed = raw.trim().strip_prefix('v').unwrap_or(raw.trim());
    let (core_str, pre_str) = match trimmed.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (trimmed, None),
    };
    let mut parts = core_str.split('.');
    let major = parts.next()?.parse::<u128>().ok()?;
    let minor = parts.next()?.parse::<u128>().ok()?;
    let patch = parts.next()?.parse::<u128>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    let prerelease = match pre_str {
        None => Vec::new(),
        Some(raw_pre) => {
            if raw_pre.is_empty() {
                return None;
            }
            let mut ids = Vec::new();
            for seg in raw_pre.split('.') {
                if seg.is_empty() || !seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
                    return None;
                }
                ids.push(seg.to_owned());
            }
            ids
        }
    };
    Some(ParsedSemver {
        core: [major, minor, patch],
        prerelease,
    })
}

pub(crate) fn compare_semver(a_raw: &str, b_raw: &str) -> Option<Ordering> {
    let a = parse_semver(a_raw)?;
    let b = parse_semver(b_raw)?;
    for idx in 0..3 {
        match a.core[idx].cmp(&b.core[idx]) {
            Ordering::Equal => {}
            ord => return Some(ord),
        }
    }
    match (a.prerelease.is_empty(), b.prerelease.is_empty()) {
        (true, true) => Some(Ordering::Equal),
        (true, false) => Some(Ordering::Greater),
        (false, true) => Some(Ordering::Less),
        (false, false) => {
            let max_len = a.prerelease.len().max(b.prerelease.len());
            for idx in 0..max_len {
                let Some(x) = a.prerelease.get(idx) else {
                    return Some(Ordering::Less);
                };
                let Some(y) = b.prerelease.get(idx) else {
                    return Some(Ordering::Greater);
                };
                let x_num = x.parse::<u128>().ok();
                let y_num = y.parse::<u128>().ok();
                let ord = match (x_num, y_num) {
                    (Some(xn), Some(yn)) => xn.cmp(&yn),
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (None, None) => x.cmp(y),
                };
                if ord != Ordering::Equal {
                    return Some(ord);
                }
            }
            Some(Ordering::Equal)
        }
    }
}

async fn fetch_bounded_json(url: &Url, max_bytes: usize) -> Result<Value, String> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
        .build()
        .map_err(|e| format!("build update HTTP client: {e}"))?;
    let mut resp = client
        .get(url.clone())
        .header(reqwest::header::ACCEPT, "application/json")
        .header(reqwest::header::CACHE_CONTROL, "no-cache")
        .send()
        .await
        .map_err(|e| format!("fetch update metadata: {e}"))?;
    let final_url = resp.url();
    let final_scheme_ok = final_url.scheme() == "https"
        || (allow_loopback_http() && final_url.scheme() == "http" && is_loopback_host(final_url));
    if !final_scheme_ok {
        return Err("update redirect downgraded to disallowed transport".to_owned());
    }
    if !resp.status().is_success() {
        return Err(format!("update metadata HTTP {}", resp.status().as_u16()));
    }
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        return Err("update metadata Content-Length exceeds limit".to_owned());
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| format!("read update metadata body: {e}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err("update metadata body exceeds limit".to_owned());
        }
        buf.extend_from_slice(&chunk);
    }
    serde_json::from_slice::<Value>(&buf).map_err(|e| format!("parse update metadata JSON: {e}"))
}

pub fn app_update_env(app: &AppHandle) -> AppUpdateEnvWire {
    let current_version = app.package_info().version.to_string();
    let cfg = resolve_update_config();
    let update_configured = cfg.is_some();
    let auto_install_configured = cfg!(desktop) && cfg.as_ref().is_some_and(|c| c.pubkey.is_some());
    AppUpdateEnvWire {
        current_version,
        platform: current_platform_kind(),
        update_configured,
        auto_install_configured,
        release_page_url: cfg.and_then(|c| c.release_page_url),
    }
}

pub async fn check_app_update(app: &AppHandle) -> Result<NativeUpdateCheckWire, String> {
    let current_version = app.package_info().version.to_string();
    let platform = current_platform_kind();
    let Some(cfg) = resolve_update_config() else {
        return Ok(NativeUpdateCheckWire {
            current_version,
            platform,
            manifest: None,
            changelog: None,
            auto_install_ready: false,
        });
    };

    let manifest = fetch_bounded_json(&cfg.manifest_url, MAX_MANIFEST_BYTES).await?;
    let latest_version = manifest
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let is_newer = compare_semver(latest_version, &current_version) == Some(Ordering::Greater);

    let changelog = if is_newer {
        fetch_bounded_json(&cfg.changelog_url, MAX_CHANGELOG_BYTES)
            .await
            .ok()
    } else {
        None
    };

    #[cfg(desktop)]
    let auto_install_ready = if is_newer && let Some(ref pubkey) = cfg.pubkey {
        match app
            .updater_builder()
            .pubkey(pubkey.clone())
            .timeout(Duration::from_secs(HTTP_TIMEOUT_SECS))
            .endpoints(vec![cfg.manifest_url.clone()])
            .and_then(|builder| builder.build())
        {
            Ok(updater) => matches!(updater.check().await, Ok(Some(_))),
            Err(_) => false,
        }
    } else {
        false
    };

    #[cfg(not(desktop))]
    let auto_install_ready = false;

    Ok(NativeUpdateCheckWire {
        current_version,
        platform,
        manifest: Some(manifest),
        changelog,
        auto_install_ready,
    })
}

#[cfg(desktop)]
pub async fn install_desktop_update(app: &AppHandle) -> Result<(), String> {
    let cfg = resolve_update_config()
        .ok_or_else(|| "desktop updater is not configured for this build".to_owned())?;
    let pubkey = cfg
        .pubkey
        .ok_or_else(|| "desktop updater signing key is not configured".to_owned())?;

    let updater = app
        .updater_builder()
        .pubkey(pubkey)
        .timeout(Duration::from_secs(120))
        .endpoints(vec![cfg.manifest_url])
        .map_err(|e| format!("configure updater endpoint: {e}"))?
        .build()
        .map_err(|e| format!("build updater: {e}"))?;

    let Some(update) = updater
        .check()
        .await
        .map_err(|e| format!("check signed update: {e}"))?
    else {
        return Err("no newer signed update is available for this platform".to_owned());
    };

    let mut downloaded_bytes: u64 = 0;
    let mut last_emitted_pct: Option<u64> = None;
    let app_progress = app.clone();
    let app_finish = app.clone();

    update
        .download_and_install(
            move |chunk_len, content_len| {
                downloaded_bytes = downloaded_bytes.saturating_add(chunk_len as u64);
                let pct = content_len
                    .and_then(|total| downloaded_bytes.saturating_mul(100).checked_div(total));
                let should_emit = match (pct, last_emitted_pct) {
                    (Some(cur), Some(prev)) => cur > prev || cur >= 100,
                    _ => true,
                };
                if should_emit {
                    last_emitted_pct = pct;
                    drop(app_progress.emit(
                        "host://update-progress",
                        json!({
                            "phase": "downloading",
                            "downloadedBytes": downloaded_bytes,
                            "totalBytes": content_len,
                        }),
                    ));
                }
            },
            move || {
                drop(app_finish.emit(
                    "host://update-progress",
                    json!({
                        "phase": "installing",
                    }),
                ));
            },
        )
        .await
        .map_err(|e| format!("download and install update: {e}"))?;

    app.restart();
}

#[cfg(not(desktop))]
pub async fn install_desktop_update(_app: &AppHandle) -> Result<(), String> {
    Err("in-app automatic update install is only available on desktop".to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_repo_and_base_url_safely() {
        let from_repo = build_config_from_values(None, Some("example/workspace"), Some("PUBKEY"))
            .expect("repo config");
        assert_eq!(
            from_repo.manifest_url.as_str(),
            "https://github.com/example/workspace/releases/latest/download/latest.json"
        );
        assert_eq!(
            from_repo.changelog_url.as_str(),
            "https://github.com/example/workspace/releases/latest/download/changelog.json"
        );
        assert_eq!(
            from_repo.release_page_url.as_deref(),
            Some("https://github.com/example/workspace/releases/latest")
        );
        assert_eq!(from_repo.pubkey.as_deref(), Some("PUBKEY"));

        let from_base = build_config_from_values(
            Some("https://updates.example.com/channel/"),
            Some("example/workspace"),
            None,
        )
        .expect("base config");
        assert_eq!(
            from_base.manifest_url.as_str(),
            "https://updates.example.com/channel/latest.json"
        );
        assert_eq!(
            from_base.changelog_url.as_str(),
            "https://updates.example.com/channel/changelog.json"
        );
        assert!(from_base.pubkey.is_none());

        assert!(build_config_from_values(Some("http://evil.example.com"), None, None).is_none());
        assert!(
            build_config_from_values(Some("https://user:pass@updates.example.com"), None, None)
                .is_none()
        );
        assert!(build_config_from_values(None, Some("../escape"), None).is_none());
        assert!(build_config_from_values(None, Some("a/b/c"), None).is_none());
    }

    #[test]
    fn semver_comparison_handles_calver_leading_zeros_and_prereleases() {
        assert_eq!(
            compare_semver("2026.01.03", "2026.1.3"),
            Some(Ordering::Equal)
        );
        assert_eq!(
            compare_semver("2026.1.10", "2026.1.2"),
            Some(Ordering::Greater)
        );
        assert_eq!(
            compare_semver("2026.1.3-rc.1", "2026.1.3"),
            Some(Ordering::Less)
        );
        assert_eq!(
            compare_semver("2026.1.3-rc.10", "2026.1.3-rc.2"),
            Some(Ordering::Greater)
        );
        assert_eq!(compare_semver("not-a-version", "1.0.0"), None);
    }
}
