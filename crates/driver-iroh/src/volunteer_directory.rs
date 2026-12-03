//! HTTP client and wire validation for the optional equal-peer BlindDrop Volunteer Directory.
//!
//! Security & privacy invariants:
//! - Clients NEVER trust the directory's authority: every fetched item is a raw canonical CBOR
//!   `BlindVolunteerCardV1` that the caller verifies via Ed25519 + BLAKE3 PoW + pinned `volunteer_vk`.
//! - Only opt-in desktop/CLI volunteers post heartbeats (default ~45 min interval + on mode change).
//! - Mobile/Web clients only perform read-only CDN-cached `GET /v1/volunteers.json` fetches.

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
/// Hard cap on a single volunteer card CBOR payload (4 KiB).
pub const MAX_VOLUNTEER_CARD_CBOR_BYTES: usize = 4096;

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

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SnapshotWire {
    version: u64,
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

/// Parses a `GET /v1/volunteers.json` snapshot payload into raw canonical CBOR card bytes.
pub fn parse_volunteer_snapshot_json(raw: &str) -> Result<Vec<Vec<u8>>, String> {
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
    let mut out = Vec::with_capacity(doc.volunteers.len());
    for item in doc.volunteers {
        let hex_str = item.card_cbor_hex.trim();
        if hex_str.is_empty() || hex_str.len() > MAX_VOLUNTEER_CARD_CBOR_BYTES * 2 {
            continue;
        }
        if let Ok(bytes) = hex::decode(hex_str)
            && !bytes.is_empty()
            && bytes.len() <= MAX_VOLUNTEER_CARD_CBOR_BYTES
        {
            out.push(bytes);
        }
    }
    Ok(out)
}

#[cfg(not(target_arch = "wasm32"))]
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

/// Fetches raw canonical `BlindVolunteerCardV1` CBOR payloads from `GET <base>/v1/volunteers.json`.
#[cfg(not(target_arch = "wasm32"))]
pub async fn fetch_volunteer_cards_cbor(base_url: &str) -> Result<Vec<Vec<u8>>, String> {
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
        std::str::from_utf8(&bytes).map_err(|_| "volunteer snapshot is not UTF-8".to_owned())?;
    parse_volunteer_snapshot_json(text)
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
    fn parse_snapshot_enforces_version_and_decodes_hex() {
        let ok_json = r#"{"version":1,"generatedAtMs":1,"ttlSeconds":300,"volunteers":[{"cardCborHex":"010203","uptimeSec":10}]}"#;
        let cards = parse_volunteer_snapshot_json(ok_json).expect("valid snapshot");
        assert_eq!(cards, vec![vec![1, 2, 3]]);

        let bad_ver = r#"{"version":2,"volunteers":[]}"#;
        assert!(parse_volunteer_snapshot_json(bad_ver).is_err());
    }
}
