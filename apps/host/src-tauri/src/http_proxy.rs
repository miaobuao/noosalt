use std::collections::BTreeMap;
use std::net::IpAddr;
use std::num::NonZeroU16;
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::Method;
use space_os::runtime_services::host;
use space_os::runtime_services::model::{HttpHostPolicyDecision, HttpSchemeKind};
use tokio::sync::{mpsc, watch};
use url::Url;

const MAX_REDIRECT_HOPS: usize = 5;
const CONNECT_TIMEOUT_SECS: u64 = 30;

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

#[derive(Clone)]
pub enum TargetAuthorizer {
    Kernel {
        node_id: u64,
        pid: u64,
    },
    #[cfg(test)]
    AllowLoopbackForTest,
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
            Self::AllowLoopbackForTest => Ok(true),
        }
    }
}

fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                // Carrier-grade NAT 100.64.0.0/10
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0b1100_0000) == 64)
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || ((v6.segments()[0] & 0xfe00) == 0xfc00) // unique local fc00::/7
                || ((v6.segments()[0] & 0xffc0) == 0xfe80) // link-local fe80::/10
                || v6.to_ipv4_mapped().is_some_and(|v4| is_forbidden_ip(IpAddr::V4(v4)))
        }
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

async fn validate_hop(url: &Url, auth: &TargetAuthorizer) -> Result<(), ProxyError> {
    let (scheme, host_str, port) = parse_scheme_host_port(url)?;
    let allow_explicit_loopback = auth.authorize(scheme, &host_str, port).await?;

    if !allow_explicit_loopback {
        if host_str == "localhost" || host_str.ends_with(".localhost") {
            return Err(ProxyError::Forbidden(
                "loopback targets are forbidden".to_owned(),
            ));
        }
        let lookup_target = format!("{host_str}:{}", port.get());
        let addrs = tokio::net::lookup_host(lookup_target)
            .await
            .map_err(|e| ProxyError::Upstream(format!("DNS resolution failed: {e}")))?;
        let mut saw_any = false;
        for sock in addrs {
            saw_any = true;
            if is_forbidden_ip(sock.ip()) {
                return Err(ProxyError::Forbidden(format!(
                    "blocked non-public IP address {}",
                    sock.ip()
                )));
            }
        }
        if !saw_any {
            return Err(ProxyError::Upstream("DNS returned no addresses".to_owned()));
        }
    }
    Ok(())
}

pub async fn execute_streaming_http_proxy(
    spec: ProxyRequestSpec,
    auth: TargetAuthorizer,
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<ProxyStreamResponse, ProxyError> {
    if *cancel_rx.borrow() {
        return Err(ProxyError::Cancelled);
    }

    let mut current_url = Url::parse(spec.url.trim())
        .map_err(|e| ProxyError::BadRequest(format!("invalid URL: {e}")))?;
    let mut current_method = parse_method(&spec.method)?;
    let mut current_body = spec.body;

    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(CONNECT_TIMEOUT_SECS))
        .build()
        .map_err(|e| ProxyError::Upstream(format!("build HTTP client: {e}")))?;

    let mut hops = 0usize;
    let upstream_res = loop {
        if *cancel_rx.borrow() {
            return Err(ProxyError::Cancelled);
        }
        validate_hop(&current_url, &auth).await?;

        let mut req_builder = client.request(current_method.clone(), current_url.clone());
        for (k, v) in &spec.headers {
            if !is_forbidden_request_header(k) {
                req_builder = req_builder.header(k.as_str(), v.as_str());
            }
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
            current_url = current_url
                .join(loc_str)
                .map_err(|e| ProxyError::Upstream(format!("invalid redirect target: {e}")))?;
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
