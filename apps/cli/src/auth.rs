//! Authentication, constant-time secret verification, brute-force rate limiting,
//! bounded session management, and same-origin checks for the headless C/S server.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::{HeaderMap, header};
use url::Url;
use zeroize::Zeroize;

pub const SESSION_COOKIE_NAME: &str = "ns_session";
pub const CSRF_HEADER_NAME: &str = "x-host-csrf";
pub const MIN_EXPLICIT_SECRET_LEN: usize = 16;

const EPHEMERAL_SECRET_BYTES: usize = 24;
const SESSION_TOKEN_BYTES: usize = 32;
const MAX_SESSIONS: usize = 32;
const SESSION_IDLE_TTL: Duration = Duration::from_secs(24 * 60 * 60);

const DEFAULT_MAX_IP_FAILURES: u32 = 5;
const DEFAULT_IP_WINDOW: Duration = Duration::from_secs(5 * 60);
const DEFAULT_BASE_LOCKOUT: Duration = Duration::from_secs(5 * 60);
const DEFAULT_ESCALATED_LOCKOUT: Duration = Duration::from_secs(15 * 60);
const DEFAULT_MAX_TRACKED_IPS: usize = 4096;
const DEFAULT_GLOBAL_WINDOW: Duration = Duration::from_secs(60);
const DEFAULT_GLOBAL_MAX_FAILURES: usize = 60;

/// Generate a high-entropy URL-safe random token (`192` bits by default).
pub fn generate_ephemeral_secret() -> Result<String, String> {
    random_url_token(EPHEMERAL_SECRET_BYTES)
}

fn random_url_token(num_bytes: usize) -> Result<String, String> {
    let mut bytes = vec![0u8; num_bytes];
    getrandom::fill(&mut bytes).map_err(|e| format!("CSPRNG failure: {e}"))?;
    let encoded = URL_SAFE_NO_PAD.encode(&bytes);
    bytes.zeroize();
    Ok(encoded)
}

/// Length-hiding, constant-time access secret verifier backed by a per-boot keyed BLAKE3 digest.
pub struct AuthVerifier {
    boot_salt: [u8; 32],
    expected_digest: blake3::Hash,
}

impl AuthVerifier {
    pub fn from_secret(secret: &str) -> Result<Self, String> {
        if secret.is_empty() {
            return Err("access secret must not be empty".to_owned());
        }
        let mut boot_salt = [0u8; 32];
        getrandom::fill(&mut boot_salt).map_err(|e| format!("CSPRNG failure: {e}"))?;
        let expected_digest = blake3::keyed_hash(&boot_salt, secret.as_bytes());
        Ok(Self {
            boot_salt,
            expected_digest,
        })
    }

    pub fn verify(&self, candidate: &str) -> bool {
        if candidate.is_empty() {
            return false;
        }
        let actual = blake3::keyed_hash(&self.boot_salt, candidate.as_bytes());
        // `blake3::Hash::eq` uses constant-time comparison internally.
        actual == self.expected_digest
    }
}

impl Drop for AuthVerifier {
    fn drop(&mut self) {
        self.boot_salt.zeroize();
    }
}

#[derive(Clone, Debug)]
struct IpFailureRecord {
    window_start: Instant,
    failures: u32,
    lockout_strikes: u32,
    locked_until: Option<Instant>,
    last_seen: Instant,
}

/// Bounded per-IP + global brute-force rate limiter for secret login attempts.
pub struct AuthRateLimiter {
    max_ip_failures: u32,
    ip_window: Duration,
    base_lockout: Duration,
    escalated_lockout: Duration,
    max_tracked_ips: usize,
    global_window: Duration,
    global_max_failures: usize,
    per_ip: HashMap<IpAddr, IpFailureRecord>,
    global_failures: VecDeque<Instant>,
}

impl Default for AuthRateLimiter {
    fn default() -> Self {
        Self {
            max_ip_failures: DEFAULT_MAX_IP_FAILURES,
            ip_window: DEFAULT_IP_WINDOW,
            base_lockout: DEFAULT_BASE_LOCKOUT,
            escalated_lockout: DEFAULT_ESCALATED_LOCKOUT,
            max_tracked_ips: DEFAULT_MAX_TRACKED_IPS,
            global_window: DEFAULT_GLOBAL_WINDOW,
            global_max_failures: DEFAULT_GLOBAL_MAX_FAILURES,
            per_ip: HashMap::new(),
            global_failures: VecDeque::new(),
        }
    }
}

impl AuthRateLimiter {
    pub fn check(&mut self, ip: IpAddr, now: Instant) -> Result<(), Duration> {
        self.prune_global(now);
        if self.global_failures.len() >= self.global_max_failures {
            let retry = self
                .global_failures
                .front()
                .map(|oldest| {
                    let elapsed = now.saturating_duration_since(*oldest);
                    self.global_window.saturating_sub(elapsed)
                })
                .unwrap_or(Duration::from_secs(1))
                .max(Duration::from_secs(1));
            return Err(retry);
        }

        if let Some(rec) = self.per_ip.get_mut(&ip) {
            rec.last_seen = now;
            if let Some(until) = rec.locked_until {
                if now < until {
                    return Err(until
                        .saturating_duration_since(now)
                        .max(Duration::from_secs(1)));
                }
                rec.locked_until = None;
                rec.failures = 0;
                rec.window_start = now;
            }
        }
        Ok(())
    }

    pub fn record_failure(&mut self, ip: IpAddr, now: Instant) -> Option<Duration> {
        self.prune_global(now);
        self.global_failures.push_back(now);

        if !self.per_ip.contains_key(&ip) && self.per_ip.len() >= self.max_tracked_ips {
            self.evict_oldest_ip(now);
        }

        let rec = self.per_ip.entry(ip).or_insert_with(|| IpFailureRecord {
            window_start: now,
            failures: 0,
            lockout_strikes: 0,
            locked_until: None,
            last_seen: now,
        });
        rec.last_seen = now;

        if now.saturating_duration_since(rec.window_start) >= self.ip_window {
            rec.window_start = now;
            rec.failures = 0;
        }
        rec.failures = rec.failures.saturating_add(1);

        if rec.failures >= self.max_ip_failures {
            rec.lockout_strikes = rec.lockout_strikes.saturating_add(1);
            let lockout = if rec.lockout_strikes >= 2 {
                self.escalated_lockout
            } else {
                self.base_lockout
            };
            rec.locked_until = Some(now + lockout);
            rec.failures = 0;
            return Some(lockout);
        }
        None
    }

    pub fn record_success(&mut self, ip: IpAddr) {
        self.per_ip.remove(&ip);
    }

    fn prune_global(&mut self, now: Instant) {
        while let Some(front) = self.global_failures.front() {
            if now.saturating_duration_since(*front) >= self.global_window {
                self.global_failures.pop_front();
            } else {
                break;
            }
        }
    }

    fn evict_oldest_ip(&mut self, now: Instant) {
        // Prefer evicting unlocked entries with the oldest `last_seen` so active lockouts
        // cannot be trivially evicted by an attacker rotating source IPs.
        let candidate = self
            .per_ip
            .iter()
            .filter(|(_, r)| r.locked_until.is_none_or(|u| now >= u))
            .min_by_key(|(_, r)| r.last_seen)
            .map(|(k, _)| *k)
            .or_else(|| {
                self.per_ip
                    .iter()
                    .min_by_key(|(_, r)| r.last_seen)
                    .map(|(k, _)| *k)
            });
        if let Some(key) = candidate {
            self.per_ip.remove(&key);
        }
    }
}

struct SessionEntry {
    csrf_token: String,
    csrf_digest: blake3::Hash,
    last_seen: Instant,
}

/// Bounded in-memory server session store with idle expiry and per-session CSRF tokens.
pub struct SessionStore {
    salt: [u8; 32],
    sessions: HashMap<String, SessionEntry>,
    idle_ttl: Duration,
    max_sessions: usize,
}

impl SessionStore {
    pub fn new() -> Result<Self, String> {
        let mut salt = [0u8; 32];
        getrandom::fill(&mut salt).map_err(|e| format!("CSPRNG failure: {e}"))?;
        Ok(Self {
            salt,
            sessions: HashMap::new(),
            idle_ttl: SESSION_IDLE_TTL,
            max_sessions: MAX_SESSIONS,
        })
    }

    pub fn create(&mut self, now: Instant) -> Result<(String, String), String> {
        self.prune_expired(now);
        while self.sessions.len() >= self.max_sessions {
            let oldest = self
                .sessions
                .iter()
                .min_by_key(|(_, v)| v.last_seen)
                .map(|(k, _)| k.clone());
            if let Some(key) = oldest {
                self.sessions.remove(&key);
            } else {
                break;
            }
        }
        let session_id = random_url_token(SESSION_TOKEN_BYTES)?;
        let csrf_token = random_url_token(SESSION_TOKEN_BYTES)?;
        let csrf_digest = blake3::keyed_hash(&self.salt, csrf_token.as_bytes());
        self.sessions.insert(
            session_id.clone(),
            SessionEntry {
                csrf_token: csrf_token.clone(),
                csrf_digest,
                last_seen: now,
            },
        );
        Ok((session_id, csrf_token))
    }

    pub fn validate(&mut self, session_id: &str, now: Instant) -> Option<String> {
        self.prune_expired(now);
        let entry = self.sessions.get_mut(session_id)?;
        entry.last_seen = now;
        Some(entry.csrf_token.clone())
    }

    pub fn validate_with_csrf(&mut self, session_id: &str, csrf: &str, now: Instant) -> bool {
        self.prune_expired(now);
        let Some(entry) = self.sessions.get_mut(session_id) else {
            return false;
        };
        if csrf.is_empty() {
            return false;
        }
        let actual = blake3::keyed_hash(&self.salt, csrf.as_bytes());
        if actual != entry.csrf_digest {
            return false;
        }
        entry.last_seen = now;
        true
    }

    pub fn revoke(&mut self, session_id: &str) {
        self.sessions.remove(session_id);
    }

    fn prune_expired(&mut self, now: Instant) {
        let ttl = self.idle_ttl;
        self.sessions
            .retain(|_, v| now.saturating_duration_since(v.last_seen) < ttl);
    }
}

impl Drop for SessionStore {
    fn drop(&mut self) {
        self.salt.zeroize();
    }
}

/// Extract the `ns_session` cookie value from HTTP request headers.
pub fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for raw in headers.get_all(header::COOKIE) {
        let Ok(s) = raw.to_str() else {
            continue;
        };
        for pair in s.split(';') {
            let trimmed = pair.trim();
            if let Some((name, val)) = trimmed.split_once('=')
                && name.trim() == SESSION_COOKIE_NAME
            {
                let value = val.trim();
                if !value.is_empty() {
                    return Some(value.to_owned());
                }
            }
        }
    }
    None
}

fn normalize_authority(scheme: &str, host: &str, port: Option<u16>) -> String {
    let default_port = match scheme {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    };
    let host_lc = host.to_ascii_lowercase();
    match port {
        Some(p) if Some(p) != default_port => format!("{host_lc}:{p}"),
        _ => host_lc,
    }
}

fn normalize_host_header(raw_host: &str, scheme_hint: &str) -> Option<String> {
    let trimmed = raw_host.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('@') {
        return None;
    }
    let parsed = Url::parse(&format!("{scheme_hint}://{trimmed}")).ok()?;
    let host = parsed.host_str()?;
    Some(normalize_authority(scheme_hint, host, parsed.port()))
}

/// Verify that the request's `Origin` header matches the `Host` header (CSRF & CSWSH defense).
///
/// When `require_origin_header` is `true` (used for WebSocket upgrades), a missing `Origin`
/// header is rejected.
pub fn verify_same_origin(headers: &HeaderMap, require_origin_header: bool) -> bool {
    let Some(raw_host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some(raw_origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return !require_origin_header;
    };
    let Ok(origin_url) = Url::parse(raw_origin.trim()) else {
        return false;
    };
    let scheme = origin_url.scheme();
    if scheme != "http" && scheme != "https" {
        return false;
    }
    let Some(origin_host) = origin_url.host_str() else {
        return false;
    };
    let origin_auth = normalize_authority(scheme, origin_host, origin_url.port());
    let Some(host_auth) = normalize_host_header(raw_host, scheme) else {
        return false;
    };
    origin_auth == host_auth
}

/// Detect whether the client connected over HTTPS behind an explicitly trusted reverse proxy.
///
/// Untrusted `X-Forwarded-Proto` / `Forwarded` headers are ignored unless `trust_proxy` is enabled.
pub fn is_secure_request(headers: &HeaderMap, trust_proxy: bool) -> bool {
    if !trust_proxy {
        return false;
    }
    if let Some(proto) = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        && proto
            .split(',')
            .next()
            .is_some_and(|p| p.trim().eq_ignore_ascii_case("https"))
    {
        return true;
    }
    if let Some(fwd) = headers.get("forwarded").and_then(|v| v.to_str().ok())
        && fwd.split(',').next().is_some_and(|first| {
            first.split(';').any(|param| {
                param.trim().split_once('=').is_some_and(|(k, v)| {
                    k.trim().eq_ignore_ascii_case("proto")
                        && v.trim().trim_matches('"').eq_ignore_ascii_case("https")
                })
            })
        })
    {
        return true;
    }
    false
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};

    use http::{HeaderMap, HeaderValue, header};

    use super::*;

    #[test]
    fn secret_verifier_accepts_exact_and_rejects_mismatch() {
        let secret = generate_ephemeral_secret().expect("generate secret");
        assert!(secret.len() >= 32);
        let verifier = AuthVerifier::from_secret(&secret).expect("verifier");
        assert!(verifier.verify(&secret));
        assert!(!verifier.verify(""));
        assert!(!verifier.verify(&format!("{secret}x")));
        assert!(!verifier.verify(&secret[..secret.len() - 1]));
    }

    #[test]
    fn rate_limiter_locks_out_after_five_failures_and_resets_on_success() {
        let mut limiter = AuthRateLimiter::default();
        let ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42));
        let other_ip = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 99));
        let t0 = Instant::now();

        for i in 0..4 {
            assert!(limiter.check(ip, t0).is_ok(), "attempt {i} allowed");
            assert!(limiter.record_failure(ip, t0).is_none());
        }
        assert!(limiter.check(ip, t0).is_ok());
        let lockout = limiter.record_failure(ip, t0);
        assert_eq!(lockout, Some(DEFAULT_BASE_LOCKOUT));

        // Locked IP is blocked; other IP still allowed.
        assert!(limiter.check(ip, t0 + Duration::from_secs(10)).is_err());
        assert!(
            limiter
                .check(other_ip, t0 + Duration::from_secs(10))
                .is_ok()
        );

        // After base lockout expires, second lockout escalates.
        let t1 = t0 + DEFAULT_BASE_LOCKOUT + Duration::from_secs(1);
        assert!(limiter.check(ip, t1).is_ok());
        for _ in 0..4 {
            assert!(limiter.record_failure(ip, t1).is_none());
        }
        assert_eq!(
            limiter.record_failure(ip, t1),
            Some(DEFAULT_ESCALATED_LOCKOUT)
        );

        // Success clears lockout state.
        limiter.record_success(ip);
        assert!(limiter.check(ip, t1).is_ok());
    }

    #[test]
    fn rate_limiter_enforces_global_cap_and_bounds_ip_table() {
        let mut limiter = AuthRateLimiter {
            max_tracked_ips: 4,
            global_max_failures: 3,
            ..AuthRateLimiter::default()
        };
        let t0 = Instant::now();
        for i in 1..=3u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, i));
            assert!(limiter.check(ip, t0).is_ok());
            limiter.record_failure(ip, t0);
        }
        // Global limit now tripped even for a fresh IP.
        let fresh = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 99));
        assert!(limiter.check(fresh, t0).is_err());

        // After global window passes, new attempts succeed and IP map remains bounded.
        let t1 = t0 + DEFAULT_GLOBAL_WINDOW + Duration::from_secs(1);
        for i in 10..20u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 1, i));
            limiter.record_failure(ip, t1);
        }
        assert!(limiter.per_ip.len() <= 4);
    }

    #[test]
    fn session_store_validates_csrf_expiry_and_revocation() {
        let mut store = SessionStore::new().expect("store");
        let t0 = Instant::now();
        let (sid, csrf) = store.create(t0).expect("create");
        assert_eq!(store.validate(&sid, t0), Some(csrf.clone()));
        assert!(store.validate_with_csrf(&sid, &csrf, t0));
        assert!(!store.validate_with_csrf(&sid, "wrong-csrf", t0));

        // Expired after idle TTL.
        let expired = t0 + SESSION_IDLE_TTL + Duration::from_secs(1);
        assert!(store.validate(&sid, expired).is_none());

        let (sid2, csrf2) = store.create(expired).expect("create2");
        store.revoke(&sid2);
        assert!(!store.validate_with_csrf(&sid2, &csrf2, expired));
    }

    #[test]
    fn cookie_extraction_and_same_origin_checks() {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_static("other=1; ns_session=abc123; theme=dark"),
        );
        assert_eq!(extract_session_cookie(&headers).as_deref(), Some("abc123"));

        headers.insert(header::HOST, HeaderValue::from_static("192.168.1.10:8787"));
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://192.168.1.10:8787"),
        );
        assert!(verify_same_origin(&headers, true));

        // Cross-port origin must fail.
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("http://192.168.1.10:9999"),
        );
        assert!(!verify_same_origin(&headers, true));

        // Default HTTPS port normalization.
        headers.insert(
            header::HOST,
            HeaderValue::from_static("nas.example.com:443"),
        );
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://nas.example.com"),
        );
        assert!(verify_same_origin(&headers, true));

        // Missing Origin rejected when required (WebSocket), allowed when optional.
        headers.remove(header::ORIGIN);
        assert!(!verify_same_origin(&headers, true));
        assert!(verify_same_origin(&headers, false));
    }

    #[test]
    fn forwarded_proto_headers_ignored_unless_trust_proxy_enabled() {
        let mut h_xfp = HeaderMap::new();
        h_xfp.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        assert!(!is_secure_request(&h_xfp, false));
        assert!(is_secure_request(&h_xfp, true));

        let mut h_fwd = HeaderMap::new();
        h_fwd.insert(
            "forwarded",
            HeaderValue::from_static("for=1.2.3.4;proto=https"),
        );
        assert!(!is_secure_request(&h_fwd, false));
        assert!(is_secure_request(&h_fwd, true));

        let mut h_spoof = HeaderMap::new();
        h_spoof.insert(
            "forwarded",
            HeaderValue::from_static("for=1.2.3.4;proto=http, for=5.6.7.8;proto=https"),
        );
        assert!(!is_secure_request(&h_spoof, true));
    }
}
