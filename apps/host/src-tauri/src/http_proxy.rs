use std::collections::{BTreeMap, VecDeque};
use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::num::NonZeroU16;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::Method;
use space_os::runtime_services::host;
use space_os::runtime_services::model::{HttpHostPolicyDecision, HttpSchemeKind};
use space_os::runtime_services::process::is_non_public_ip;
use tokio::sync::{mpsc, watch};
use url::{Host, Url};

use crate::local_origin::AllowedLoopbackPorts;

const MAX_REDIRECT_HOPS: usize = 5;
const CONNECT_TIMEOUT_SECS: u64 = 30;
const MAX_PINNED_CLIENTS: usize = 32;

#[derive(Debug)]
pub enum ProxyError {
    BadRequest(String),
    Forbidden(String),
    Upstream(String),
    Cancelled,
}

impl std::fmt::Display for ProxyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadRequest(m) | Self::Forbidden(m) | Self::Upstream(m) => f.write_str(m),
            Self::Cancelled => f.write_str("stream aborted"),
        }
    }
}

pub struct ProxyRequestSpec {
    pub url: String,
    pub method: String,
    pub headers: BTreeMap<String, String>,
    pub body: Option<Vec<u8>>,
}

pub struct ProxyStreamResponse {
    pub status: u16,
    pub content_type: Option<String>,
    pub chunks: mpsc::Receiver<Result<bytes::Bytes, ProxyError>>,
}

#[cfg(test)]
pub type TestAuthorizerFn =
    Arc<dyn Fn(HttpSchemeKind, &str, NonZeroU16) -> Result<bool, ProxyError> + Send + Sync>;

#[derive(Clone)]
pub enum TargetAuthorizer {
    Kernel {
        node_id: u64,
        pid: u64,
    },
    #[cfg(test)]
    PolicyFn(TestAuthorizerFn),
}

impl TargetAuthorizer {
    async fn authorize(
        &self,
        scheme: HttpSchemeKind,
        host_name: &str,
        port: NonZeroU16,
    ) -> Result<bool, ProxyError> {
        match self {
            Self::Kernel { node_id, pid } => {
                let decision = host::proc_check_http_target(
                    *node_id,
                    *pid,
                    scheme,
                    host_name.to_owned(),
                    port,
                )
                .await
                .map_err(|e| ProxyError::Forbidden(e.message))?;
                match decision {
                    HttpHostPolicyDecision::Allowed {
                        is_explicit_loopback,
                    } => Ok(is_explicit_loopback),
                    HttpHostPolicyDecision::RequiresApproval { .. } => Err(ProxyError::Forbidden(
                        format!("permission prompt required for {host_name}:{port}"),
                    )),
                    HttpHostPolicyDecision::Denied { reason } => Err(ProxyError::Forbidden(reason)),
                }
            }
            #[cfg(test)]
            Self::PolicyFn(policy) => policy(scheme, host_name, port),
        }
    }
}

pub type DnsResolveFuture =
    Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, ProxyError>> + Send>>;

pub trait HostDnsResolver: Send + Sync {
    fn resolve(&self, host: String, port: NonZeroU16) -> DnsResolveFuture;
}

struct SystemDnsResolver;

impl HostDnsResolver for SystemDnsResolver {
    fn resolve(&self, host: String, port: NonZeroU16) -> DnsResolveFuture {
        Box::pin(async move {
            let lookup_target = format!("{host}:{}", port.get());
            let addrs = tokio::net::lookup_host(lookup_target)
                .await
                .map_err(|e| ProxyError::Upstream(format!("DNS resolution failed: {e}")))?;
            Ok(addrs.collect())
        })
    }
}

/// Per-hop DNS resolver pinning the exact validated `SocketAddr` list while keeping the
/// original URL host intact for TLS SNI, certificate hostname verification, and `Host` headers.
struct PinnedDnsResolver {
    expected_host: String,
    addrs: Vec<SocketAddr>,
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

fn is_forbidden_request_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "host"
            | "connection"
            | "keep-alive"
            | "content-length"
            | "transfer-encoding"
            | "upgrade"
            | "te"
            | "trailer"
            | "cookie"
            | "origin"
            | "referer"
    ) || lower.starts_with("proxy-")
        || lower.starts_with("sec-")
        || lower.starts_with("x-spacekernel-")
}

fn is_cross_origin_sensitive_header(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "authorization" || lower == "proxy-authorization"
}

fn parse_method(raw: &str) -> Result<Method, ProxyError> {
    let upper = raw.trim().to_ascii_uppercase();
    match upper.as_str() {
        "GET" => Ok(Method::GET),
        "POST" => Ok(Method::POST),
        "PUT" => Ok(Method::PUT),
        "PATCH" => Ok(Method::PATCH),
        "DELETE" => Ok(Method::DELETE),
        "HEAD" => Ok(Method::HEAD),
        _ => Err(ProxyError::BadRequest(format!(
            "unsupported HTTP method '{raw}'"
        ))),
    }
}

fn parse_scheme_host_port(url: &Url) -> Result<(HttpSchemeKind, String, NonZeroU16), ProxyError> {
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ProxyError::BadRequest(
            "credentials in URL are forbidden".to_owned(),
        ));
    }
    let scheme = match url.scheme() {
        "http" => HttpSchemeKind::Http,
        "https" => HttpSchemeKind::Https,
        other => {
            return Err(ProxyError::BadRequest(format!(
                "unsupported URL scheme '{other}'"
            )));
        }
    };
    let host_str = url
        .host_str()
        .ok_or_else(|| ProxyError::BadRequest("URL host is required".to_owned()))?
        .to_ascii_lowercase();
    let raw_port = url
        .port_or_known_default()
        .ok_or_else(|| ProxyError::BadRequest("URL port is required".to_owned()))?;
    let port = NonZeroU16::new(raw_port)
        .ok_or_else(|| ProxyError::BadRequest("URL port must be non-zero".to_owned()))?;
    Ok((scheme, host_str, port))
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => IpAddr::V4(v4),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
    }
}

fn is_loopback_or_unspecified(ip: IpAddr) -> bool {
    let c = canonical_ip(ip);
    c.is_loopback() || c.is_unspecified()
}

fn is_blocked_internal_loopback_port(blocked_ports: &AllowedLoopbackPorts, port: u16) -> bool {
    blocked_ports.is_known_or_retired(port) || (cfg!(debug_assertions) && port == 1420)
}

fn check_ip_allowed(
    ip: IpAddr,
    port: NonZeroU16,
    allow_explicit_loopback: bool,
    blocked_ports: &AllowedLoopbackPorts,
) -> Result<(), ProxyError> {
    let c = canonical_ip(ip);
    if (c.is_loopback() || c.is_unspecified())
        && is_blocked_internal_loopback_port(blocked_ports, port.get())
    {
        return Err(ProxyError::Forbidden(format!(
            "blocked internal host loopback target {ip}:{port}"
        )));
    }
    if allow_explicit_loopback {
        if !c.is_loopback() && is_non_public_ip(c) {
            return Err(ProxyError::Forbidden(format!(
                "blocked non-public IP address {ip}"
            )));
        }
    } else if is_non_public_ip(c) {
        return Err(ProxyError::Forbidden(format!(
            "blocked non-public IP address {ip}"
        )));
    }
    Ok(())
}

fn base_client_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
}

fn shared_literal_client() -> Result<reqwest::Client, ProxyError> {
    static SHARED_CLIENT: OnceLock<Result<reqwest::Client, String>> = OnceLock::new();
    match SHARED_CLIENT.get_or_init(|| base_client_builder().build().map_err(|e| e.to_string())) {
        Ok(client) => Ok(client.clone()),
        Err(msg) => Err(ProxyError::Upstream(format!("build HTTP client: {msg}"))),
    }
}

type PinnedClientKey = (String, Vec<SocketAddr>);

fn client_for_pinned_dns(pinned: PinnedDnsResolver) -> Result<reqwest::Client, ProxyError> {
    static PINNED_CACHE: OnceLock<Mutex<VecDeque<(PinnedClientKey, reqwest::Client)>>> =
        OnceLock::new();
    let cache = PINNED_CACHE.get_or_init(|| Mutex::new(VecDeque::new()));
    let mut sorted_addrs = pinned.addrs.clone();
    sorted_addrs.sort_unstable();
    let key = (pinned.expected_host.clone(), sorted_addrs);

    if let Ok(guard) = cache.lock()
        && let Some((_, existing)) = guard.iter().find(|(k, _)| *k == key)
    {
        return Ok(existing.clone());
    }

    let client = base_client_builder()
        .dns_resolver(Arc::new(pinned))
        .build()
        .map_err(|e| ProxyError::Upstream(format!("build HTTP client: {e}")))?;

    if let Ok(mut guard) = cache.lock() {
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

async fn validate_and_pin_hop(
    url: &Url,
    auth: &TargetAuthorizer,
    dns: &dyn HostDnsResolver,
    blocked_ports: &AllowedLoopbackPorts,
) -> Result<Option<PinnedDnsResolver>, ProxyError> {
    let (scheme, host_str, port) = parse_scheme_host_port(url)?;

    // Unconditionally block active or retired internal host loopback ports BEFORE authorization.
    match url.host() {
        Some(Host::Ipv4(v4)) => {
            let ip = IpAddr::V4(v4);
            if is_loopback_or_unspecified(ip)
                && is_blocked_internal_loopback_port(blocked_ports, port.get())
            {
                return Err(ProxyError::Forbidden(format!(
                    "blocked internal host loopback target {ip}:{port}"
                )));
            }
        }
        Some(Host::Ipv6(v6)) => {
            let ip = IpAddr::V6(v6);
            if is_loopback_or_unspecified(ip)
                && is_blocked_internal_loopback_port(blocked_ports, port.get())
            {
                return Err(ProxyError::Forbidden(format!(
                    "blocked internal host loopback target {ip}:{port}"
                )));
            }
        }
        Some(Host::Domain(domain)) => {
            let lower_domain = domain.to_ascii_lowercase();
            if (lower_domain == "localhost" || lower_domain.ends_with(".localhost"))
                && is_blocked_internal_loopback_port(blocked_ports, port.get())
            {
                return Err(ProxyError::Forbidden(format!(
                    "blocked internal host loopback target {lower_domain}:{port}"
                )));
            }
        }
        None => return Err(ProxyError::BadRequest("URL host is required".to_owned())),
    }

    let allow_explicit_loopback = auth.authorize(scheme, &host_str, port).await?;

    match url.host() {
        Some(Host::Ipv4(v4)) => {
            check_ip_allowed(IpAddr::V4(v4), port, allow_explicit_loopback, blocked_ports)?;
            Ok(None)
        }
        Some(Host::Ipv6(v6)) => {
            check_ip_allowed(IpAddr::V6(v6), port, allow_explicit_loopback, blocked_ports)?;
            Ok(None)
        }
        Some(Host::Domain(domain)) => {
            let lower_domain = domain.to_ascii_lowercase();
            if !allow_explicit_loopback
                && (lower_domain == "localhost" || lower_domain.ends_with(".localhost"))
            {
                return Err(ProxyError::Forbidden(
                    "loopback targets are forbidden".to_owned(),
                ));
            }
            let raw_addrs = dns.resolve(lower_domain.clone(), port).await?;
            if raw_addrs.is_empty() {
                return Err(ProxyError::Upstream("DNS returned no addresses".to_owned()));
            }
            let mut pinned_addrs = Vec::new();
            for sock in raw_addrs {
                check_ip_allowed(sock.ip(), port, allow_explicit_loopback, blocked_ports)?;
                pinned_addrs.push(SocketAddr::new(sock.ip(), port.get()));
            }
            Ok(Some(PinnedDnsResolver {
                expected_host: lower_domain,
                addrs: pinned_addrs,
            }))
        }
        None => Err(ProxyError::BadRequest("URL host is required".to_owned())),
    }
}

pub async fn execute_streaming_http_proxy(
    spec: ProxyRequestSpec,
    auth: TargetAuthorizer,
    blocked_ports: Arc<AllowedLoopbackPorts>,
    cancel_rx: watch::Receiver<bool>,
) -> Result<ProxyStreamResponse, ProxyError> {
    execute_streaming_http_proxy_with_dns(spec, auth, blocked_ports, cancel_rx, &SystemDnsResolver)
        .await
}

pub async fn execute_streaming_http_proxy_with_dns(
    spec: ProxyRequestSpec,
    auth: TargetAuthorizer,
    blocked_ports: Arc<AllowedLoopbackPorts>,
    mut cancel_rx: watch::Receiver<bool>,
    dns: &dyn HostDnsResolver,
) -> Result<ProxyStreamResponse, ProxyError> {
    if *cancel_rx.borrow() {
        return Err(ProxyError::Cancelled);
    }

    let mut current_url = Url::parse(spec.url.trim())
        .map_err(|e| ProxyError::BadRequest(format!("invalid URL: {e}")))?;
    let mut current_method = parse_method(&spec.method)?;
    let mut current_body = spec.body;
    let mut effective_headers: BTreeMap<String, String> = spec
        .headers
        .into_iter()
        .filter(|(k, _)| !is_forbidden_request_header(k))
        .collect();

    let mut hops = 0usize;
    let upstream_res = loop {
        if *cancel_rx.borrow() {
            return Err(ProxyError::Cancelled);
        }
        let pinned_dns =
            validate_and_pin_hop(&current_url, &auth, dns, blocked_ports.as_ref()).await?;

        let client = match pinned_dns {
            Some(pinned) => client_for_pinned_dns(pinned)?,
            None => shared_literal_client()?,
        };

        let mut req_builder = client.request(current_method.clone(), current_url.clone());
        for (k, v) in &effective_headers {
            req_builder = req_builder.header(k.as_str(), v.as_str());
        }
        if let Some(body) = current_body.clone() {
            req_builder = req_builder.body(body);
        }

        let res = tokio::select! {
            biased;
            changed = cancel_rx.changed() => {
                if changed.is_err() || *cancel_rx.borrow() {
                    return Err(ProxyError::Cancelled);
                }
                return Err(ProxyError::Cancelled);
            }
            sent = req_builder.send() => {
                sent.map_err(|e| ProxyError::Upstream(format!("upstream request failed: {e}")))?
            }
        };

        let status = res.status();
        if status.is_redirection() {
            let Some(loc) = res.headers().get(reqwest::header::LOCATION) else {
                break res;
            };
            if hops >= MAX_REDIRECT_HOPS {
                return Err(ProxyError::Upstream("too many redirects".to_owned()));
            }
            let loc_str = loc
                .to_str()
                .map_err(|_| ProxyError::Upstream("invalid redirect Location header".to_owned()))?;
            let prev_origin = current_url.origin();
            let next_url = current_url
                .join(loc_str)
                .map_err(|e| ProxyError::Upstream(format!("invalid redirect target: {e}")))?;
            if next_url.origin() != prev_origin {
                effective_headers.retain(|k, _| !is_cross_origin_sensitive_header(k));
            }
            current_url = next_url;
            if status.as_u16() == 303
                || ((status.as_u16() == 301 || status.as_u16() == 302)
                    && current_method == Method::POST)
            {
                current_method = Method::GET;
                current_body = None;
            }
            hops += 1;
            continue;
        }
        break res;
    };

    let status = upstream_res.status().as_u16();
    let content_type = upstream_res
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(ToOwned::to_owned);

    let (tx, rx) = mpsc::channel(16);
    tokio::spawn(async move {
        let mut stream = upstream_res.bytes_stream();
        loop {
            tokio::select! {
                biased;
                changed = cancel_rx.changed() => {
                    if changed.is_err() || *cancel_rx.borrow() {
                        drop(tx.send(Err(ProxyError::Cancelled)).await);
                        break;
                    }
                }
                next_item = stream.next() => {
                    match next_item {
                        Some(Ok(chunk)) => {
                            if tx.send(Ok(chunk)).await.is_err() {
                                break;
                            }
                        }
                        Some(Err(err)) => {
                            drop(tx.send(Err(ProxyError::Upstream(err.to_string()))).await);
                            break;
                        }
                        None => break,
                    }
                }
            }
        }
    });

    Ok(ProxyStreamResponse {
        status,
        content_type,
        chunks: rx,
    })
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use http::{HeaderValue, Response, StatusCode, header};
    use http_body_util::Full;
    use hyper::server::conn::http1;
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use tokio::net::TcpListener;

    use super::*;

    struct ScriptedDnsResolver {
        calls: AtomicUsize,
        responses: Vec<Result<Vec<SocketAddr>, &'static str>>,
    }

    impl HostDnsResolver for ScriptedDnsResolver {
        fn resolve(&self, _host: String, _port: NonZeroU16) -> DnsResolveFuture {
            let idx = self.calls.fetch_add(1, Ordering::SeqCst);
            let res = self
                .responses
                .get(idx)
                .cloned()
                .unwrap_or(Err("unexpected second DNS lookup"));
            Box::pin(async move { res.map_err(|m| ProxyError::Upstream(m.to_owned())) })
        }
    }

    #[tokio::test]
    async fn dns_pinning_blocks_rebinding_and_non_public_ip_resolution() {
        // 1. Non-loopback-authorized hostname resolving to loopback MUST be blocked fail-closed.
        let ssrf_dns = ScriptedDnsResolver {
            calls: AtomicUsize::new(0),
            responses: vec![Ok(vec!["127.0.0.1:443".parse().expect("addr")])],
        };
        let public_only_auth = TargetAuthorizer::PolicyFn(Arc::new(|_, _, _| Ok(false)));
        let blocked_ports = Arc::new(AllowedLoopbackPorts::default());
        let (_tx, rx) = watch::channel(false);
        let err = execute_streaming_http_proxy_with_dns(
            ProxyRequestSpec {
                url: "https://internal.example/secret".to_owned(),
                method: "GET".to_owned(),
                headers: BTreeMap::new(),
                body: None,
            },
            public_only_auth,
            Arc::clone(&blocked_ports),
            rx,
            &ssrf_dns,
        )
        .await
        .err()
        .expect("loopback DNS answer must be blocked when explicit loopback is not granted");
        assert!(matches!(err, ProxyError::Forbidden(_)));
        assert_eq!(ssrf_dns.calls.load(Ordering::SeqCst), 1);

        // 2. Validated DNS result is pinned per-hop: reqwest MUST reuse the validated SocketAddr
        //    without re-resolving (defeating TOCTOU DNS rebinding) while preserving `Host` header.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("addr").port();
        let server_task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let io = TokioIo::new(stream);
            let svc = service_fn(|req| async move {
                let host = req
                    .headers()
                    .get(header::HOST)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                Ok::<_, std::convert::Infallible>(Response::new(Full::new(bytes::Bytes::from(
                    format!("host={host}"),
                ))))
            });
            let _ = http1::Builder::new().serve_connection(io, svc).await;
        });

        let rebind_dns = ScriptedDnsResolver {
            calls: AtomicUsize::new(0),
            responses: vec![
                Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))]),
                Ok(vec![SocketAddr::from(([169, 254, 169, 254], port))]),
            ],
        };
        let scoped_auth = TargetAuthorizer::PolicyFn(Arc::new(move |scheme, host, p| {
            if scheme == HttpSchemeKind::Http && host == "pinned.test" && p.get() == port {
                Ok(true)
            } else {
                Err(ProxyError::Forbidden("unexpected target".to_owned()))
            }
        }));
        let (_tx2, rx2) = watch::channel(false);
        let mut resp = execute_streaming_http_proxy_with_dns(
            ProxyRequestSpec {
                url: format!("http://pinned.test:{port}/ok"),
                method: "GET".to_owned(),
                headers: BTreeMap::new(),
                body: None,
            },
            scoped_auth,
            blocked_ports,
            rx2,
            &rebind_dns,
        )
        .await
        .expect("pinned DNS request must succeed");
        assert_eq!(resp.status, 200);
        let mut body = Vec::new();
        while let Some(chunk) = resp.chunks.recv().await {
            body.extend_from_slice(&chunk.expect("chunk"));
        }
        assert_eq!(
            String::from_utf8(body).expect("utf8"),
            format!("host=pinned.test:{port}")
        );
        assert_eq!(
            rebind_dns.calls.load(Ordering::SeqCst),
            1,
            "pinned hop must resolve DNS exactly once"
        );
        server_task.abort();
    }

    #[tokio::test]
    async fn cross_origin_redirect_strips_authorization_while_same_origin_preserves_it() {
        let listener_b = TcpListener::bind("127.0.0.1:0").await.expect("bind b");
        let port_b = listener_b.local_addr().expect("addr b").port();
        let task_b = tokio::spawn(async move {
            let (stream, _) = listener_b.accept().await.expect("accept b");
            let io = TokioIo::new(stream);
            let svc = service_fn(|req| async move {
                let auth = req
                    .headers()
                    .get(header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("NONE")
                    .to_owned();
                Ok::<_, std::convert::Infallible>(Response::new(Full::new(bytes::Bytes::from(
                    format!("b_auth={auth}"),
                ))))
            });
            let _ = http1::Builder::new().serve_connection(io, svc).await;
        });

        let listener_a = TcpListener::bind("127.0.0.1:0").await.expect("bind a");
        let port_a = listener_a.local_addr().expect("addr a").port();
        let task_a = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener_a.accept().await else {
                    break;
                };
                tokio::spawn(async move {
                    let io = TokioIo::new(stream);
                    let svc = service_fn(move |req| async move {
                        let path = req.uri().path().to_owned();
                        if path == "/same" {
                            let mut res = Response::new(Full::new(bytes::Bytes::new()));
                            *res.status_mut() = StatusCode::FOUND;
                            res.headers_mut()
                                .insert(header::LOCATION, HeaderValue::from_static("/same-target"));
                            return Ok::<_, std::convert::Infallible>(res);
                        }
                        if path == "/same-target" {
                            let auth = req
                                .headers()
                                .get(header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok())
                                .unwrap_or("NONE")
                                .to_owned();
                            return Ok(Response::new(Full::new(bytes::Bytes::from(format!(
                                "a_auth={auth}"
                            )))));
                        }
                        if path == "/cross" {
                            let mut res = Response::new(Full::new(bytes::Bytes::new()));
                            *res.status_mut() = StatusCode::FOUND;
                            res.headers_mut().insert(
                                header::LOCATION,
                                HeaderValue::from_str(&format!("http://127.0.0.1:{port_b}/target"))
                                    .expect("loc"),
                            );
                            return Ok(res);
                        }
                        Ok(Response::new(Full::new(bytes::Bytes::from_static(
                            b"not-found",
                        ))))
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        let allow_ab = TargetAuthorizer::PolicyFn(Arc::new(move |scheme, host, port| {
            if scheme == HttpSchemeKind::Http
                && host == "127.0.0.1"
                && (port.get() == port_a || port.get() == port_b)
            {
                Ok(true)
            } else {
                Err(ProxyError::Forbidden("denied".to_owned()))
            }
        }));

        let blocked_ports = Arc::new(AllowedLoopbackPorts::default());
        // 1. Same-origin 302 preserves Authorization header.
        let (_tx1, rx1) = watch::channel(false);
        let mut same_resp = execute_streaming_http_proxy(
            ProxyRequestSpec {
                url: format!("http://127.0.0.1:{port_a}/same"),
                method: "GET".to_owned(),
                headers: BTreeMap::from([(
                    "Authorization".to_owned(),
                    "Bearer secret-123".to_owned(),
                )]),
                body: None,
            },
            allow_ab.clone(),
            Arc::clone(&blocked_ports),
            rx1,
        )
        .await
        .expect("same-origin redirect");
        let mut same_body = Vec::new();
        while let Some(chunk) = same_resp.chunks.recv().await {
            same_body.extend_from_slice(&chunk.expect("chunk"));
        }
        assert_eq!(
            String::from_utf8(same_body).expect("utf8"),
            "a_auth=Bearer secret-123"
        );

        // 2. Cross-origin 302 MUST strip Authorization header.
        let (_tx2, rx2) = watch::channel(false);
        let mut cross_resp = execute_streaming_http_proxy(
            ProxyRequestSpec {
                url: format!("http://127.0.0.1:{port_a}/cross"),
                method: "GET".to_owned(),
                headers: BTreeMap::from([(
                    "Authorization".to_owned(),
                    "Bearer secret-123".to_owned(),
                )]),
                body: None,
            },
            allow_ab,
            blocked_ports,
            rx2,
        )
        .await
        .expect("cross-origin redirect");
        let mut cross_body = Vec::new();
        while let Some(chunk) = cross_resp.chunks.recv().await {
            cross_body.extend_from_slice(&chunk.expect("chunk"));
        }
        assert_eq!(
            String::from_utf8(cross_body).expect("utf8"),
            "b_auth=NONE",
            "cross-origin redirect MUST strip Authorization"
        );

        task_a.abort();
        task_b.abort();
    }

    #[tokio::test]
    async fn blocks_active_and_retired_host_loopback_ports_before_authorization() {
        let blocked_ports = Arc::new(AllowedLoopbackPorts::default());
        assert!(blocked_ports.register(41234));
        assert!(blocked_ports.register(41235));
        blocked_ports.unregister(41235); // retired but must stay blocked

        let auth_calls = Arc::new(AtomicUsize::new(0));
        let auth_calls_clone = Arc::clone(&auth_calls);
        let permissive_auth = TargetAuthorizer::PolicyFn(Arc::new(move |_, _, _| {
            auth_calls_clone.fetch_add(1, Ordering::SeqCst);
            Ok(true)
        }));

        for url in [
            "http://127.0.0.1:41234/secret",
            "http://[::1]:41234/secret",
            "http://[::ffff:127.0.0.1]:41234/secret",
            "http://0.0.0.0:41234/secret",
            "http://localhost:41234/secret",
            "http://127.0.0.1:41235/retired",
        ] {
            let (_tx, rx) = watch::channel(false);
            let err = execute_streaming_http_proxy(
                ProxyRequestSpec {
                    url: url.to_owned(),
                    method: "GET".to_owned(),
                    headers: BTreeMap::new(),
                    body: None,
                },
                permissive_auth.clone(),
                Arc::clone(&blocked_ports),
                rx,
            )
            .await
            .err()
            .expect("host loopback port must be rejected");
            assert!(
                matches!(err, ProxyError::Forbidden(_)),
                "expected Forbidden for {url}, got {err:?}"
            );
        }
        assert_eq!(
            auth_calls.load(Ordering::SeqCst),
            0,
            "active and retired loopback ports must be rejected before calling authorizer"
        );

        // Domain resolving to an active internal loopback port MUST be rejected even if authorized.
        let dns = ScriptedDnsResolver {
            calls: AtomicUsize::new(0),
            responses: vec![
                Ok(vec!["127.0.0.1:41234".parse().expect("addr")]),
                Ok(vec!["[::ffff:127.0.0.1]:41235".parse().expect("addr")]),
            ],
        };
        for url in [
            "http://rebind-active.test:41234/steal",
            "http://rebind-retired.test:41235/steal",
        ] {
            let (_tx, rx) = watch::channel(false);
            let err = execute_streaming_http_proxy_with_dns(
                ProxyRequestSpec {
                    url: url.to_owned(),
                    method: "GET".to_owned(),
                    headers: BTreeMap::new(),
                    body: None,
                },
                permissive_auth.clone(),
                Arc::clone(&blocked_ports),
                rx,
                &dns,
            )
            .await
            .err()
            .expect("DNS-resolved host loopback port must be rejected");
            assert!(matches!(err, ProxyError::Forbidden(_)));
        }
    }

    #[tokio::test]
    async fn explicit_loopback_authorization_still_rejects_link_local_and_private_ips() {
        let blocked_ports = Arc::new(AllowedLoopbackPorts::default());
        let allow_loopback_auth = TargetAuthorizer::PolicyFn(Arc::new(|_, _, _| Ok(true)));

        for url in [
            "http://169.254.169.254:80/latest/meta-data/",
            "http://[::ffff:169.254.169.254]:80/latest/meta-data/",
            "http://10.0.0.1:8080/internal",
            "http://192.168.1.1:8080/router",
            "http://0.0.0.0:8080/any",
        ] {
            let (_tx, rx) = watch::channel(false);
            let err = execute_streaming_http_proxy(
                ProxyRequestSpec {
                    url: url.to_owned(),
                    method: "GET".to_owned(),
                    headers: BTreeMap::new(),
                    body: None,
                },
                allow_loopback_auth.clone(),
                Arc::clone(&blocked_ports),
                rx,
            )
            .await
            .err()
            .expect(
                "non-loopback private/link-local IP must be rejected even with explicit loopback",
            );
            assert!(
                matches!(err, ProxyError::Forbidden(_)),
                "expected Forbidden for {url}, got {err:?}"
            );
        }

        // Domain resolving to cloud metadata IP must also be rejected even when allow_explicit_loopback=true.
        let metadata_dns = ScriptedDnsResolver {
            calls: AtomicUsize::new(0),
            responses: vec![Ok(vec!["169.254.169.254:80".parse().expect("addr")])],
        };
        let (_tx, rx) = watch::channel(false);
        let err = execute_streaming_http_proxy_with_dns(
            ProxyRequestSpec {
                url: "http://local-dev.test:80/latest/meta-data/".to_owned(),
                method: "GET".to_owned(),
                headers: BTreeMap::new(),
                body: None,
            },
            allow_loopback_auth,
            blocked_ports,
            rx,
            &metadata_dns,
        )
        .await
        .err()
        .expect("metadata IP via DNS must be rejected");
        assert!(matches!(err, ProxyError::Forbidden(_)));
    }
}
