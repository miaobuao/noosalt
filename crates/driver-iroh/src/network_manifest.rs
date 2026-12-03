//! Signed static network manifest verification, anti-rollback watermark,
//! and offline-resilient cache loading.
//!
//! Works identically on native and WASM32 targets (pure Ed25519 strict
//! verification with deterministic canonical signing bytes); native builds also
//! provide bounded HTTPS fetching and atomic on-disk cache persistence.

use std::collections::BTreeSet;
use std::fmt;

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use iroh::RelayUrl;
use node_substrate::hal::EndpointId;
use serde::{Deserialize, Serialize};
use url::Url;

/// Schema version locked to `1` during development.
pub const NETWORK_MANIFEST_SCHEMA_VERSION: u64 = 1;
/// Hard byte cap on fetched or cached manifest JSON payloads (64 KiB).
pub const MAX_NETWORK_MANIFEST_BYTES: usize = 64 * 1024;
/// Maximum number of relay URLs permitted in a single manifest.
pub const MAX_MANIFEST_RELAYS: usize = 32;
/// Maximum number of always-online blind anchor endpoint IDs permitted in a manifest.
pub const MAX_MANIFEST_BLIND_ANCHORS: usize = 64;
/// Maximum trusted Ed25519 verification roots accepted simultaneously (supports key rotation).
pub const MAX_MANIFEST_TRUST_ROOTS: usize = 4;

/// Optional runtime / compile-time env var pointing at a signed static JSON manifest URL.
pub const ENV_NETWORK_MANIFEST_URL: &str = "SPACE_NETWORK_MANIFEST_URL";
/// Optional runtime / compile-time env var listing `<key_id>:<64-hex-ed25519-pubkey>` roots.
pub const ENV_NETWORK_MANIFEST_PUBKEYS: &str = "SPACE_NETWORK_MANIFEST_PUBKEYS";

const SIGNING_DOMAIN_PREFIX: &str = "spacekernel/network-manifest/v1\n";

/// A pinned Ed25519 public key root authorized to sign network manifests.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ManifestTrustRoot {
    pub key_id: String,
    pub verifying_key: [u8; 32],
}

impl ManifestTrustRoot {
    /// Parses `<key_id>:<64-hex-pubkey>` entries separated by commas.
    pub fn parse_list(raw: &str) -> Result<Vec<Self>, ManifestError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(Vec::new());
        }
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        for entry in trimmed.split(',') {
            let part = entry.trim();
            if part.is_empty() {
                return Err(ManifestError::InvalidTrustRoot(
                    "empty trust root entry".into(),
                ));
            }
            let Some((key_id_raw, hex_raw)) = part.split_once(':') else {
                return Err(ManifestError::InvalidTrustRoot(format!(
                    "expected '<key_id>:<hex>', got '{part}'"
                )));
            };
            let key_id = key_id_raw.trim();
            if !is_valid_key_id(key_id) {
                return Err(ManifestError::InvalidTrustRoot(format!(
                    "invalid key_id '{key_id}'"
                )));
            }
            let decoded = hex::decode(hex_raw.trim()).map_err(|e| {
                ManifestError::InvalidTrustRoot(format!("invalid key hex for '{key_id}': {e}"))
            })?;
            let key_bytes: [u8; 32] = decoded.try_into().map_err(|_| {
                ManifestError::InvalidTrustRoot(format!(
                    "key '{key_id}' must be 32 bytes (64 hex chars)"
                ))
            })?;
            // Validate Ed25519 point decompression up front.
            VerifyingKey::from_bytes(&key_bytes).map_err(|e| {
                ManifestError::InvalidTrustRoot(format!("invalid Ed25519 key '{key_id}': {e}"))
            })?;
            if !seen.insert(key_id.to_owned()) {
                return Err(ManifestError::InvalidTrustRoot(format!(
                    "duplicate key_id '{key_id}'"
                )));
            }
            out.push(Self {
                key_id: key_id.to_owned(),
                verifying_key: key_bytes,
            });
            if out.len() > MAX_MANIFEST_TRUST_ROOTS {
                return Err(ManifestError::InvalidTrustRoot(format!(
                    "too many trust roots (max {MAX_MANIFEST_TRUST_ROOTS})"
                )));
            }
        }
        Ok(out)
    }

    /// Resolves trust roots from runtime env (native) or compile-time env.
    pub fn from_runtime_env() -> Result<Vec<Self>, ManifestError> {
        #[cfg(not(target_arch = "wasm32"))]
        let runtime_raw = std::env::var(ENV_NETWORK_MANIFEST_PUBKEYS).ok();
        #[cfg(target_arch = "wasm32")]
        let runtime_raw: Option<String> = None;

        let raw = runtime_raw
            .as_deref()
            .or(option_env!("SPACE_NETWORK_MANIFEST_PUBKEYS"));
        match raw {
            Some(v) => Self::parse_list(v),
            None => Ok(Vec::new()),
        }
    }
}

/// Resolves the optional default manifest URL from runtime env (native) or compile-time env.
pub fn default_manifest_url_from_env() -> Option<String> {
    #[cfg(not(target_arch = "wasm32"))]
    let runtime_raw = std::env::var(ENV_NETWORK_MANIFEST_URL).ok();
    #[cfg(target_arch = "wasm32")]
    let runtime_raw: Option<String> = None;

    runtime_raw
        .as_deref()
        .or(option_env!("SPACE_NETWORK_MANIFEST_URL"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManifestError {
    TooLarge { actual: usize, max: usize },
    InvalidJson(String),
    VersionTooNew(u64),
    UnsupportedVersion(u64),
    InvalidField(String),
    InvalidTrustRoot(String),
    UnknownKeyId(String),
    InvalidSignature,
    Rollback { found_seq: u64, min_seq: u64 },
    Fetch(String),
    Io(String),
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { actual, max } => {
                write!(f, "network manifest size {actual} exceeds limit {max}")
            }
            Self::InvalidJson(e) => write!(f, "invalid network manifest JSON: {e}"),
            Self::VersionTooNew(v) => {
                write!(
                    f,
                    "network manifest schema_version {v} is newer than supported v1"
                )
            }
            Self::UnsupportedVersion(v) => {
                write!(f, "unsupported network manifest schema_version {v}")
            }
            Self::InvalidField(msg) => write!(f, "invalid network manifest field: {msg}"),
            Self::InvalidTrustRoot(msg) => write!(f, "invalid manifest trust root: {msg}"),
            Self::UnknownKeyId(id) => write!(f, "untrusted manifest signing key_id '{id}'"),
            Self::InvalidSignature => {
                write!(f, "network manifest Ed25519 signature verification failed")
            }
            Self::Rollback { found_seq, min_seq } => {
                write!(
                    f,
                    "network manifest rollback rejected: seq {found_seq} < watermark {min_seq}"
                )
            }
            Self::Fetch(msg) => write!(f, "failed to fetch network manifest: {msg}"),
            Self::Io(msg) => write!(f, "network manifest cache I/O error: {msg}"),
        }
    }
}

impl std::error::Error for ManifestError {}

#[derive(Serialize, Deserialize)]
struct VersionProbeWire {
    schema_version: u64,
}

#[derive(Serialize, Deserialize)]
struct SignedManifestWire {
    schema_version: u64,
    key_id: String,
    seq: u64,
    issued_at_ms: u64,
    relays: Vec<String>,
    #[serde(default)]
    blind_anchors: Vec<String>,
    signature_hex: String,
}

/// Verified, immutable network bootstrap manifest.
///
/// Intentionally does NOT derive `serde::Deserialize` so callers cannot bypass
/// schema-version gating, canonicalization, Ed25519 verification, or anti-rollback checks.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkManifest {
    seq: u64,
    issued_at_ms: u64,
    key_id: String,
    relays: Vec<RelayUrl>,
    blind_anchors: Vec<EndpointId>,
    raw_json: String,
}

impl NetworkManifest {
    pub fn seq(&self) -> u64 {
        self.seq
    }

    pub fn issued_at_ms(&self) -> u64 {
        self.issued_at_ms
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn relays(&self) -> &[RelayUrl] {
        &self.relays
    }

    pub fn blind_anchors(&self) -> &[EndpointId] {
        &self.blind_anchors
    }

    pub fn raw_json(&self) -> &str {
        &self.raw_json
    }

    /// Parses, version-gates, strictly Ed25519-verifies, and anti-rollback checks a signed
    /// static network manifest JSON document.
    pub fn verify_json(
        raw_json: &str,
        trust_roots: &[ManifestTrustRoot],
        min_seq: Option<u64>,
    ) -> Result<Self, ManifestError> {
        if raw_json.len() > MAX_NETWORK_MANIFEST_BYTES {
            return Err(ManifestError::TooLarge {
                actual: raw_json.len(),
                max: MAX_NETWORK_MANIFEST_BYTES,
            });
        }
        let probe: VersionProbeWire = serde_json::from_str(raw_json)
            .map_err(|e| ManifestError::InvalidJson(e.to_string()))?;
        if probe.schema_version > NETWORK_MANIFEST_SCHEMA_VERSION {
            return Err(ManifestError::VersionTooNew(probe.schema_version));
        }
        if probe.schema_version != NETWORK_MANIFEST_SCHEMA_VERSION {
            return Err(ManifestError::UnsupportedVersion(probe.schema_version));
        }

        let wire: SignedManifestWire = serde_json::from_str(raw_json)
            .map_err(|e| ManifestError::InvalidJson(e.to_string()))?;

        if !is_valid_key_id(&wire.key_id) {
            return Err(ManifestError::InvalidField(format!(
                "invalid key_id '{}'",
                wire.key_id
            )));
        }
        if wire.seq == 0 {
            return Err(ManifestError::InvalidField("seq must be >= 1".into()));
        }
        if wire.relays.len() > MAX_MANIFEST_RELAYS {
            return Err(ManifestError::InvalidField(format!(
                "too many relays ({} > {MAX_MANIFEST_RELAYS})",
                wire.relays.len()
            )));
        }
        if wire.blind_anchors.len() > MAX_MANIFEST_BLIND_ANCHORS {
            return Err(ManifestError::InvalidField(format!(
                "too many blind_anchors ({} > {MAX_MANIFEST_BLIND_ANCHORS})",
                wire.blind_anchors.len()
            )));
        }

        let mut relays = Vec::with_capacity(wire.relays.len());
        let mut relay_strings = Vec::with_capacity(wire.relays.len());
        let mut seen_relays = BTreeSet::new();
        for raw_url in &wire.relays {
            let trimmed = raw_url.trim();
            if trimmed != raw_url {
                return Err(ManifestError::InvalidField(
                    "relay URL contains surrounding whitespace".into(),
                ));
            }
            let parsed = validate_manifest_relay_url(trimmed)?;
            if !seen_relays.insert(trimmed.to_owned()) {
                return Err(ManifestError::InvalidField(format!(
                    "duplicate relay URL '{trimmed}'"
                )));
            }
            relay_strings.push(trimmed.to_owned());
            relays.push(parsed);
        }

        let mut blind_anchors = Vec::with_capacity(wire.blind_anchors.len());
        let mut anchor_strings = Vec::with_capacity(wire.blind_anchors.len());
        let mut seen_anchors = BTreeSet::new();
        for raw_hex in &wire.blind_anchors {
            let trimmed = raw_hex.trim();
            if trimmed != raw_hex || trimmed != trimmed.to_ascii_lowercase() {
                return Err(ManifestError::InvalidField(
                    "blind_anchor must be canonical lowercase hex".into(),
                ));
            }
            let bytes = hex::decode(trimmed).map_err(|e| {
                ManifestError::InvalidField(format!("invalid blind_anchor hex '{trimmed}': {e}"))
            })?;
            let arr: [u8; 32] = bytes.try_into().map_err(|_| {
                ManifestError::InvalidField(format!("blind_anchor '{trimmed}' must be 32 bytes"))
            })?;
            let ep = EndpointId::from_bytes(arr);
            if !seen_anchors.insert(ep) {
                return Err(ManifestError::InvalidField(format!(
                    "duplicate blind_anchor '{trimmed}'"
                )));
            }
            anchor_strings.push(trimmed.to_owned());
            blind_anchors.push(ep);
        }

        let root = trust_roots
            .iter()
            .find(|r| r.key_id == wire.key_id)
            .ok_or_else(|| ManifestError::UnknownKeyId(wire.key_id.clone()))?;
        let verifying_key = VerifyingKey::from_bytes(&root.verifying_key)
            .map_err(|_| ManifestError::InvalidSignature)?;

        let sig_bytes =
            hex::decode(wire.signature_hex.trim()).map_err(|_| ManifestError::InvalidSignature)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| ManifestError::InvalidSignature)?;
        let sig = Signature::from_bytes(&sig_arr);

        let signing_payload = canonical_signing_bytes(
            &wire.key_id,
            wire.seq,
            wire.issued_at_ms,
            &relay_strings,
            &anchor_strings,
        );
        verifying_key
            .verify_strict(signing_payload.as_bytes(), &sig)
            .map_err(|_| ManifestError::InvalidSignature)?;

        if let Some(floor) = min_seq
            && wire.seq < floor
        {
            return Err(ManifestError::Rollback {
                found_seq: wire.seq,
                min_seq: floor,
            });
        }

        Ok(Self {
            seq: wire.seq,
            issued_at_ms: wire.issued_at_ms,
            key_id: wire.key_id,
            relays,
            blind_anchors,
            raw_json: raw_json.to_owned(),
        })
    }
}

/// Generates a signed static network manifest JSON document (for tests and release automation).
pub fn sign_network_manifest(
    signing_key: &SigningKey,
    key_id: &str,
    seq: u64,
    issued_at_ms: u64,
    relays: &[String],
    blind_anchors: &[EndpointId],
) -> Result<String, ManifestError> {
    if !is_valid_key_id(key_id) {
        return Err(ManifestError::InvalidField(format!(
            "invalid key_id '{key_id}'"
        )));
    }
    if seq == 0 {
        return Err(ManifestError::InvalidField("seq must be >= 1".into()));
    }
    let mut clean_relays = Vec::with_capacity(relays.len());
    for raw in relays {
        let trimmed = raw.trim();
        let _ = validate_manifest_relay_url(trimmed)?;
        clean_relays.push(trimmed.to_owned());
    }
    let anchor_strings: Vec<String> = blind_anchors
        .iter()
        .map(|ep| hex::encode(ep.as_bytes()))
        .collect();
    let payload =
        canonical_signing_bytes(key_id, seq, issued_at_ms, &clean_relays, &anchor_strings);
    let sig = signing_key.sign(payload.as_bytes());
    let wire = SignedManifestWire {
        schema_version: NETWORK_MANIFEST_SCHEMA_VERSION,
        key_id: key_id.to_owned(),
        seq,
        issued_at_ms,
        relays: clean_relays,
        blind_anchors: anchor_strings,
        signature_hex: hex::encode(sig.to_bytes()),
    };
    serde_json::to_string_pretty(&wire).map_err(|e| ManifestError::InvalidJson(e.to_string()))
}

/// Offline-resilient manifest resolution:
/// - Always prefers a valid newer fetched manifest over cached.
/// - Preserves the last verified cached manifest when fetching or verifying fails (except
///   `VersionTooNew`, which fails closed instead of silently masking an incompatible cache).
pub fn resolve_manifest_with_fallback(
    cached_json: Option<&str>,
    fetched_json: Option<&str>,
    trust_roots: &[ManifestTrustRoot],
) -> Result<Option<NetworkManifest>, ManifestError> {
    let cached = match cached_json {
        Some(raw) => match NetworkManifest::verify_json(raw, trust_roots, None) {
            Ok(m) => Some(m),
            Err(ManifestError::VersionTooNew(v)) => return Err(ManifestError::VersionTooNew(v)),
            Err(_) => None,
        },
        None => None,
    };
    let floor = cached.as_ref().map(NetworkManifest::seq);
    if let Some(raw) = fetched_json
        && let Ok(fresh) = NetworkManifest::verify_json(raw, trust_roots, floor)
    {
        return Ok(Some(fresh));
    }
    Ok(cached)
}

/// Validates a manifest URL (HTTPS required; HTTP allowed only for explicit loopback addresses).
pub fn validate_manifest_fetch_url(raw: &str) -> Result<Url, ManifestError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ManifestError::InvalidField("empty manifest URL".into()));
    }
    let url = Url::parse(trimmed).map_err(|e| {
        ManifestError::InvalidField(format!("invalid manifest URL '{trimmed}': {e}"))
    })?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ManifestError::InvalidField(
            "manifest URL must not contain userinfo".into(),
        ));
    }
    match url.scheme() {
        "https" => Ok(url),
        "http" => {
            let is_loopback = matches!(
                url.host_str(),
                Some("127.0.0.1" | "localhost" | "[::1]" | "::1")
            );
            if is_loopback {
                Ok(url)
            } else {
                Err(ManifestError::InvalidField(
                    "manifest URL must use https (http is only allowed for loopback)".into(),
                ))
            }
        }
        other => Err(ManifestError::InvalidField(format!(
            "unsupported manifest URL scheme '{other}'"
        ))),
    }
}

/// Fetches a signed network manifest over bounded HTTPS and verifies it against `trust_roots`.
#[cfg(not(target_arch = "wasm32"))]
pub async fn fetch_and_verify_manifest(
    url_raw: &str,
    trust_roots: &[ManifestTrustRoot],
    min_seq: Option<u64>,
) -> Result<NetworkManifest, ManifestError> {
    let url = validate_manifest_fetch_url(url_raw)?;
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::limited(3))
        .build()
        .map_err(|e| ManifestError::Fetch(e.to_string()))?;

    let mut resp = client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
        .map_err(|e| ManifestError::Fetch(e.to_string()))?;

    if !resp.status().is_success() {
        return Err(ManifestError::Fetch(format!(
            "unexpected HTTP status {}",
            resp.status()
        )));
    }
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| ManifestError::Fetch(e.to_string()))?
    {
        if buf.len().saturating_add(chunk.len()) > MAX_NETWORK_MANIFEST_BYTES {
            return Err(ManifestError::TooLarge {
                actual: buf.len().saturating_add(chunk.len()),
                max: MAX_NETWORK_MANIFEST_BYTES,
            });
        }
        buf.extend_from_slice(&chunk);
    }
    let text = String::from_utf8(buf)
        .map_err(|_| ManifestError::InvalidJson("manifest payload is not valid UTF-8".into()))?;
    NetworkManifest::verify_json(&text, trust_roots, min_seq)
}

/// Reads and re-verifies a cached manifest file from disk.
#[cfg(not(target_arch = "wasm32"))]
pub fn read_cached_manifest(
    path: &std::path::Path,
    trust_roots: &[ManifestTrustRoot],
) -> Result<Option<NetworkManifest>, ManifestError> {
    let raw = match std::fs::read_to_string(path) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(ManifestError::Io(e.to_string())),
    };
    let manifest = NetworkManifest::verify_json(&raw, trust_roots, None)?;
    Ok(Some(manifest))
}

/// Atomically persists a verified signed manifest JSON document to disk (refuses overwriting a
/// newer schema version already on disk).
#[cfg(not(target_arch = "wasm32"))]
pub fn write_cached_manifest(
    path: &std::path::Path,
    manifest: &NetworkManifest,
) -> Result<(), ManifestError> {
    if let Ok(existing) = std::fs::read_to_string(path)
        && let Ok(probe) = serde_json::from_str::<VersionProbeWire>(&existing)
        && probe.schema_version > NETWORK_MANIFEST_SCHEMA_VERSION
    {
        return Err(ManifestError::VersionTooNew(probe.schema_version));
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| ManifestError::Io(e.to_string()))?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, manifest.raw_json().as_bytes())
        .map_err(|e| ManifestError::Io(e.to_string()))?;
    std::fs::rename(&tmp, path).map_err(|e| ManifestError::Io(e.to_string()))?;
    Ok(())
}

fn is_valid_key_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 32
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn validate_manifest_relay_url(raw: &str) -> Result<RelayUrl, ManifestError> {
    if raw.is_empty() || raw.contains('?') || raw.contains('#') {
        return Err(ManifestError::InvalidField(format!(
            "relay URL '{raw}' must not be empty or contain query/fragment"
        )));
    }
    let parsed: RelayUrl = raw
        .parse()
        .map_err(|e| ManifestError::InvalidField(format!("invalid relay URL '{raw}': {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ManifestError::InvalidField(format!(
            "invalid relay URL scheme '{}'",
            parsed.scheme()
        )));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(ManifestError::InvalidField(
            "relay URL must not contain userinfo".into(),
        ));
    }
    Ok(parsed)
}

fn canonical_signing_bytes(
    key_id: &str,
    seq: u64,
    issued_at_ms: u64,
    relays: &[String],
    blind_anchors: &[String],
) -> String {
    let mut out = String::from(SIGNING_DOMAIN_PREFIX);
    out.push_str("key_id=");
    out.push_str(key_id);
    out.push('\n');
    out.push_str("seq=");
    out.push_str(&seq.to_string());
    out.push('\n');
    out.push_str("issued_at_ms=");
    out.push_str(&issued_at_ms.to_string());
    out.push('\n');
    for r in relays {
        out.push_str("relay=");
        out.push_str(r);
        out.push('\n');
    }
    for a in blind_anchors {
        out.push_str("anchor=");
        out.push_str(a);
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key(seed: u8) -> (SigningKey, ManifestTrustRoot) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let root = ManifestTrustRoot {
            key_id: format!("k{seed}"),
            verifying_key: sk.verifying_key().to_bytes(),
        };
        (sk, root)
    }

    #[test]
    fn signed_manifest_verifies_and_rejects_tampering_rollback_and_unknown_keys() {
        let (sk1, root1) = test_key(1);
        let (sk2, root2) = test_key(2);
        let anchor = EndpointId::from_bytes([0xAB; 32]);

        let json_v1 = sign_network_manifest(
            &sk1,
            &root1.key_id,
            10,
            1_700_000_000_000,
            &["https://relay-a.example.com".into()],
            &[anchor],
        )
        .expect("sign v1");

        let verified =
            NetworkManifest::verify_json(&json_v1, &[root1.clone(), root2.clone()], None)
                .expect("verify v1");
        assert_eq!(verified.seq(), 10);
        assert_eq!(verified.relays().len(), 1);
        assert_eq!(verified.blind_anchors(), &[anchor]);

        // Key rotation works cleanly with second trust root.
        let json_v2 = sign_network_manifest(
            &sk2,
            &root2.key_id,
            11,
            1_700_000_100_000,
            &[
                "https://relay-a.example.com".into(),
                "https://relay-b.example.com:8443".into(),
            ],
            &[anchor],
        )
        .expect("sign v2");
        let verified2 =
            NetworkManifest::verify_json(&json_v2, &[root1.clone(), root2.clone()], Some(10))
                .expect("verify v2");
        assert_eq!(verified2.seq(), 11);
        assert_eq!(verified2.relays().len(), 2);

        // Anti-rollback rejects seq < watermark.
        let rollback =
            NetworkManifest::verify_json(&json_v1, &[root1.clone(), root2.clone()], Some(11))
                .expect_err("rollback must fail");
        assert!(matches!(
            rollback,
            ManifestError::Rollback {
                found_seq: 10,
                min_seq: 11
            }
        ));

        // Tampered relay URL fails Ed25519 signature check.
        let tampered = json_v1.replace("relay-a.example.com", "evil.example.com");
        let err = NetworkManifest::verify_json(&tampered, std::slice::from_ref(&root1), None)
            .expect_err("tampered payload must fail");
        assert_eq!(err, ManifestError::InvalidSignature);

        // Untrusted key_id fails closed.
        let unknown = NetworkManifest::verify_json(&json_v2, std::slice::from_ref(&root1), None)
            .expect_err("untrusted key must fail");
        assert!(matches!(unknown, ManifestError::UnknownKeyId(_)));

        // VersionTooNew fails closed.
        let future = json_v1.replace("\"schema_version\": 1", "\"schema_version\": 2");
        let ver_err =
            NetworkManifest::verify_json(&future, &[root1], None).expect_err("v2 must fail closed");
        assert_eq!(ver_err, ManifestError::VersionTooNew(2));
    }

    #[test]
    fn offline_fallback_preserves_last_verified_manifest_on_bad_fetch() {
        let (sk, root) = test_key(7);
        let good_cached = sign_network_manifest(
            &sk,
            &root.key_id,
            5,
            1_700_000_000_000,
            &["https://relay-good.example.com".into()],
            &[],
        )
        .expect("sign good");
        let stale_fetched = sign_network_manifest(
            &sk,
            &root.key_id,
            4,
            1_699_000_000_000,
            &["https://relay-stale.example.com".into()],
            &[],
        )
        .expect("sign stale");

        // Stale or tampered fetch falls back cleanly to cached verified manifest.
        let chosen = resolve_manifest_with_fallback(
            Some(&good_cached),
            Some(&stale_fetched),
            std::slice::from_ref(&root),
        )
        .expect("fallback")
        .expect("cached present");
        assert_eq!(chosen.seq(), 5);

        let chosen_corrupt =
            resolve_manifest_with_fallback(Some(&good_cached), Some("not-json"), &[root])
                .expect("fallback on corrupt fetch")
                .expect("cached present");
        assert_eq!(chosen_corrupt.seq(), 5);
    }

    #[test]
    fn trust_root_list_parsing_and_fetch_url_validation() {
        let (sk, root) = test_key(9);
        let raw = format!(
            "{}:{}",
            root.key_id,
            hex::encode(sk.verifying_key().to_bytes())
        );
        let parsed = ManifestTrustRoot::parse_list(&raw).expect("parse root");
        assert_eq!(parsed, vec![root]);

        assert!(validate_manifest_fetch_url("https://manifest.example.com/net.json").is_ok());
        assert!(validate_manifest_fetch_url("http://127.0.0.1:8787/net.json").is_ok());
        assert!(validate_manifest_fetch_url("http://manifest.example.com/net.json").is_err());
        assert!(
            validate_manifest_fetch_url("https://user:pass@manifest.example.com/net.json").is_err()
        );
    }
}
