//! HTTP client and wire validation for the optional equal-peer BlindDrop Volunteer & Relay Directory.
//!
//! Security & privacy invariants:
//! - Clients NEVER trust the directory for BlindDrop authority: every volunteer item is a raw
//!   canonical CBOR `BlindVolunteerCardV1` verified by the caller via Ed25519 + BLAKE3 PoW + pinned
//!   `volunteer_vk`.
//! - Relays fetched from the directory are validated (`https://`, or loopback `http://` in tests),
//!   cached on disk for offline resilience (native), and only merged when `use_official_relays` is
//!   enabled by the user.
//! - Only opt-in desktop/CLI volunteers post heartbeats (~45 min interval + on mode change).
//! - Mobile/Web clients only perform read-only CDN-cached `GET /v1/volunteers.json` fetches.

use std::collections::BTreeSet;

use iroh::RelayUrl;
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
/// Hard cap on a single volunteer card CBOR payload (4 KiB).
pub const MAX_VOLUNTEER_CARD_CBOR_BYTES: usize = 4096;

/// Parsed directory snapshot containing validated operator-managed relay URLs and raw canonical
/// `BlindVolunteerCardV1` CBOR payloads.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DirectorySnapshot {
    pub relays: Vec<RelayUrl>,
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
        || trimmed
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotWire {
    version: u64,
    #[serde(default)]
    relays: Vec<String>,
    #[serde(default)]
    volunteers: Vec<SnapshotItemWire>,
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

/// Parses a `GET /v1/volunteers.json` snapshot payload into validated relay URLs and raw canonical
/// `BlindVolunteerCardV1` CBOR card bytes.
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

/// Fetches raw snapshot JSON and parses validated relays + volunteer cards from
/// `GET <base>/v1/volunteers.json` (Native HTTPS via `reqwest`).
#[cfg(not(target_arch = "wasm32"))]
pub async fn fetch_directory_snapshot(base_url: &str) -> Result<(String, DirectorySnapshot), String> {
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
    let text =
        String::from_utf8(bytes.to_vec()).map_err(|_| "volunteer snapshot is not UTF-8".to_owned())?;
    let parsed = parse_directory_snapshot_json(&text)?;
    Ok((text, parsed))
}

/// Fetches raw snapshot JSON and parses validated relays + volunteer cards from
/// `GET <base>/v1/volunteers.json` (Web/WASM via `globalThis.fetch`).
#[cfg(target_arch = "wasm32")]
pub async fn fetch_directory_snapshot(base_url: &str) -> Result<(String, DirectorySnapshot), String> {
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
    let text = String::from_utf8(bytes).map_err(|_| "volunteer snapshot is not UTF-8".to_owned())?;
    let parsed = parse_directory_snapshot_json(&text)?;
    Ok((text, parsed))
}

/// Fetches raw canonical `BlindVolunteerCardV1` CBOR payloads from `GET <base>/v1/volunteers.json`.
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
    std::fs::rename(&tmp, path)
        .map_err(|e| format!("commit directory snapshot cache: {e}"))?;
    Ok(())
}

/// Posts a signed canonical `BlindVolunteerCardV1` CBOR payload to `POST <base>/v1/heartbeat`.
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
    }
}
