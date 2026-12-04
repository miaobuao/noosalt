//! SSRF-hardened outbound HTTP POST transport for Push Agent delivery (desktop/CLI only).
//!
//! Defenses enforced on every request:
//! - Resolves DNS through [`PushDnsResolver`] before connecting, normalizes every returned `IpAddr`
//!   via `node_substrate::normalize_ip` (unwrapping IPv4-mapped IPv6), and rejects the ENTIRE
//!   request if ANY record in a mixed A/AAAA response is non-public (unless `allow_private_lan_targets`
//!   is explicitly enabled in `Private` mode).
//! - Pins the validated `SocketAddr` list per host via [`PinnedDnsResolver`] so reqwest never
//!   re-resolves DNS (eliminating TOCTOU DNS rebinding) while preserving TLS SNI and `Host`.
//! - Hard-disables environment proxies (`.no_proxy()`), hard-disables HTTP redirects
//!   (`.redirect(Policy::none())`), enforces 5s connect/request timeouts, and caps response body
//!   reads at 4 KiB.

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use node_substrate::{is_non_public_ip, normalize_ip};
use url::Url;

/// Maximum number of pinned-DNS `reqwest::Client` instances cached per delivery engine.
pub const MAX_PINNED_CLIENTS: usize = 64;
/// TCP/TLS connect timeout for outbound Web Push requests (`5s`).
pub const PUSH_HTTP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Total end-to-end request timeout for outbound Web Push requests (`5s`).
pub const PUSH_HTTP_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum response body bytes read from a push service (`4 KiB`).
pub const MAX_PUSH_RESPONSE_BODY_BYTES: usize = 4 * 1024;

/// Errors raised by SSRF validation or outbound push HTTP transport.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SsrfHttpError {
    DnsFailed(String),
    EmptyDnsResult,
    NonPublicIp(IpAddr),
    ClientBuild(String),
    InvalidHeader(String),
    RequestFailed(String),
}

impl fmt::Display for SsrfHttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::DnsFailed(msg) => write!(f, "DNS resolution failed: {msg}"),
            Self::EmptyDnsResult => f.write_str("DNS returned zero addresses"),
            Self::NonPublicIp(ip) => write!(f, "blocked non-public IP address {ip}"),
            Self::ClientBuild(msg) => write!(f, "HTTP client build failed: {msg}"),
            Self::InvalidHeader(msg) => write!(f, "invalid HTTP header: {msg}"),
            Self::RequestFailed(msg) => write!(f, "HTTP push request failed: {msg}"),
        }
    }
}

impl std::error::Error for SsrfHttpError {}

pub type PushDnsFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, SsrfHttpError>> + Send + 'a>>;

/// Abstract async DNS resolver for outbound push requests (production system DNS or deterministic mock).
pub trait PushDnsResolver: Send + Sync {
    fn resolve(&self, host: String, port: NonZeroU16) -> PushDnsFuture<'_>;
}

/// System DNS resolver backed by `tokio::net::lookup_host`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemPushDnsResolver;

impl PushDnsResolver for SystemPushDnsResolver {
    fn resolve(&self, host: String, port: NonZeroU16) -> PushDnsFuture<'_> {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host.as_str(), port.get()))
                .await
                .map_err(|e| SsrfHttpError::DnsFailed(e.to_string()))?;
            Ok(addrs.collect())
        })
    }
}

/// Validates a single resolved `IpAddr` against the non-public IP blocklist.
pub fn check_resolved_ip_allowed(
    ip: IpAddr,
    allow_private_lan_targets: bool,
) -> Result<IpAddr, SsrfHttpError> {
    let normalized = normalize_ip(ip);
    if !allow_private_lan_targets && is_non_public_ip(normalized) {
        return Err(SsrfHttpError::NonPublicIp(normalized));
    }
    Ok(normalized)
}

/// Resolves `host:port` with a bounded DNS timeout and validates EVERY returned `SocketAddr`.
///
/// Rejects the entire request if DNS times out, returns zero records, or if ANY single record
/// resolves to a non-public IP address (including IPv4-mapped IPv6, loopback, RFC1918, CGNAT,
/// link-local, or ULA) when `allow_private_lan_targets` is `false`.
pub async fn resolve_and_validate_ips(
    host: &str,
    port: NonZeroU16,
    allow_private_lan_targets: bool,
    dns: &dyn PushDnsResolver,
) -> Result<Vec<SocketAddr>, SsrfHttpError> {
    resolve_and_validate_ips_with_timeout(
        host,
        port,
        allow_private_lan_targets,
        dns,
        PUSH_HTTP_CONNECT_TIMEOUT,
    )
    .await
}

/// Same as [`resolve_and_validate_ips`] with an explicit DNS resolution timeout.
pub async fn resolve_and_validate_ips_with_timeout(
    host: &str,
    port: NonZeroU16,
    allow_private_lan_targets: bool,
    dns: &dyn PushDnsResolver,
    timeout: Duration,
) -> Result<Vec<SocketAddr>, SsrfHttpError> {
    let raw_addrs = tokio::time::timeout(timeout, dns.resolve(host.to_owned(), port))
        .await
        .map_err(|_| SsrfHttpError::DnsFailed("DNS resolution timed out".into()))??;
    if raw_addrs.is_empty() {
        return Err(SsrfHttpError::EmptyDnsResult);
    }
    let mut validated = Vec::with_capacity(raw_addrs.len());
    for sock in raw_addrs {
        let normalized_ip = check_resolved_ip_allowed(sock.ip(), allow_private_lan_targets)?;
        validated.push(SocketAddr::new(normalized_ip, port.get()));
    }
    Ok(validated)
}

/// Per-target DNS resolver pinning the pre-validated `SocketAddr` list so reqwest cannot perform a
/// second unvalidated lookup (blocking TOCTOU DNS rebinding).
#[derive(Clone, Debug)]
pub struct PinnedDnsResolver {
    expected_host: String,
    addrs: Vec<SocketAddr>,
}

impl PinnedDnsResolver {
    pub fn new(expected_host: String, addrs: Vec<SocketAddr>) -> Self {
        Self {
            expected_host,
            addrs,
        }
    }
}

impl reqwest::dns::Resolve for PinnedDnsResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        if !name.as_str().eq_ignore_ascii_case(&self.expected_host) {
            let msg = format!(
                "pinned DNS host mismatch: expected '{}', got '{}'",
                self.expected_host,
                name.as_str()
            );
            return Box::pin(async move {
                Err::<reqwest::dns::Addrs, _>(Box::new(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    msg,
                ))
                    as Box<dyn std::error::Error + Send + Sync>)
            });
        }
        let pinned = self.addrs.clone();
        Box::pin(async move {
            let iter: reqwest::dns::Addrs = Box::new(pinned.into_iter());
            Ok(iter)
        })
    }
}

fn base_push_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(PUSH_HTTP_CONNECT_TIMEOUT)
        .timeout(PUSH_HTTP_REQUEST_TIMEOUT)
}

type PinnedClientKey = (String, Vec<SocketAddr>);

/// Bounded FIFO/LRU cache of pinned-DNS `reqwest::Client` instances (`<= MAX_PINNED_CLIENTS`).
#[derive(Default)]
pub struct PinnedHttpClientPool {
    entries: Mutex<VecDeque<(PinnedClientKey, reqwest::Client)>>,
}

impl PinnedHttpClientPool {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_or_build(
        &self,
        pinned: PinnedDnsResolver,
    ) -> Result<reqwest::Client, SsrfHttpError> {
        let mut sorted_addrs = pinned.addrs.clone();
        sorted_addrs.sort_unstable();
        let key = (pinned.expected_host.clone(), sorted_addrs);

        if let Ok(guard) = self.entries.lock()
            && let Some((_, existing)) = guard.iter().find(|(k, _)| *k == key)
        {
            return Ok(existing.clone());
        }

        let client = base_push_client_builder()
            .dns_resolver(Arc::new(pinned))
            .build()
            .map_err(|e| SsrfHttpError::ClientBuild(e.to_string()))?;

        if let Ok(mut guard) = self.entries.lock() {
            if let Some(pos) = guard.iter().position(|(k, _)| *k == key) {
                drop(guard.remove(pos));
            }
            while guard.len() >= MAX_PINNED_CLIENTS {
                drop(guard.pop_front());
            }
            guard.push_back((key, client.clone()));
        }
        Ok(client)
    }

    pub fn cached_len(&self) -> usize {
        self.entries.lock().map(|g| g.len()).unwrap_or(0)
    }
}

/// Bounded HTTP response metadata returned by [`send_pinned_post`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundedHttpResponse {
    pub status: u16,
    pub retry_after: Option<String>,
    pub body: Vec<u8>,
    pub body_truncated: bool,
}

/// Resolves and pins DNS, enforces SSRF protections, performs an HTTP POST, and reads at most
/// [`MAX_PUSH_RESPONSE_BODY_BYTES`] bytes of response body.
#[expect(
    clippy::too_many_arguments,
    reason = "pinned POST binds URL, host/port, headers, payload, policy flag, DNS resolver, and pool"
)]
pub async fn send_pinned_post(
    url: &Url,
    host: &str,
    port: NonZeroU16,
    headers: &[(&str, String)],
    body: Vec<u8>,
    allow_private_lan_targets: bool,
    dns: &dyn PushDnsResolver,
    pool: &PinnedHttpClientPool,
) -> Result<BoundedHttpResponse, SsrfHttpError> {
    let validated_addrs =
        resolve_and_validate_ips(host, port, allow_private_lan_targets, dns).await?;
    let pinned = PinnedDnsResolver::new(host.to_owned(), validated_addrs);
    let client = pool.get_or_build(pinned)?;

    let mut req = client.post(url.clone()).body(body);
    for (name, value) in headers {
        let header_name = reqwest::header::HeaderName::from_bytes(name.as_bytes())
            .map_err(|e| SsrfHttpError::InvalidHeader(e.to_string()))?;
        let header_val = reqwest::header::HeaderValue::from_str(value)
            .map_err(|e| SsrfHttpError::InvalidHeader(e.to_string()))?;
        req = req.header(header_name, header_val);
    }

    let mut resp = req
        .send()
        .await
        .map_err(|e| SsrfHttpError::RequestFailed(e.to_string()))?;

    let status = resp.status().as_u16();
    let retry_after = resp
        .headers()
        .get(reqwest::header::RETRY_AFTER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);

    let mut body_out = Vec::new();
    let mut body_truncated = false;
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| SsrfHttpError::RequestFailed(e.to_string()))?
    {
        let remaining = MAX_PUSH_RESPONSE_BODY_BYTES.saturating_sub(body_out.len());
        if remaining == 0 {
            body_truncated = true;
            break;
        }
        if chunk.len() > remaining {
            body_out.extend_from_slice(&chunk[..remaining]);
            body_truncated = true;
            break;
        }
        body_out.extend_from_slice(&chunk);
    }

    Ok(BoundedHttpResponse {
        status,
        retry_after,
        body: body_out,
        body_truncated,
    })
}
